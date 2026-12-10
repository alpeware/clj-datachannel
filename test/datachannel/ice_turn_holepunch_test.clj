(ns datachannel.ice-turn-holepunch-test
  (:require [clojure.test :refer [deftest is testing]]
            [datachannel.api :as api]
            [datachannel.core :as dc]
            [datachannel.dtls :as dtls]
            [datachannel.sdp :as sdp]
            [datachannel.stun :as stun]
            [datachannel.turn :as turn])
  (:import [java.net InetSocketAddress]
           [java.nio ByteBuffer]
           [java.nio.channels DatagramChannel]))

(deftest test-ice-candidate-priority-and-pairing
  (testing "RFC 8445 §5.1.2 Candidate Priority calculation"
    (let [host-p (sdp/calculate-candidate-priority "host" 65535 1)
          prflx-p (sdp/calculate-candidate-priority "prflx" 65535 1)
          srflx-p (sdp/calculate-candidate-priority "srflx" 65535 1)
          relay-p (sdp/calculate-candidate-priority "relay" 65535 1)]
      ;; Type preferences: host (126) > prflx (110) > srflx (100) > relay (0)
      (is (> host-p prflx-p))
      (is (> prflx-p srflx-p))
      (is (> srflx-p relay-p))
      (is (= host-p (sdp/calculate-candidate-priority :host)))
      (is (= srflx-p (sdp/calculate-candidate-priority :srflx)))))

  (testing "RFC 8445 §6.1.2.3 Pair Priority calculation"
    (let [g (sdp/calculate-candidate-priority "host" 65535 1)
          d (sdp/calculate-candidate-priority "srflx" 65535 1)
          pair-p (sdp/calculate-pair-priority g d)]
      (is (pos? pair-p))
      ;; When controlling priority changes, pair priority reflects it
      (is (> (sdp/calculate-pair-priority g d)
             (sdp/calculate-pair-priority d d))))))

(deftest test-ice-candidate-formatting-and-parsing
  (testing "Roundtrip host candidate"
    (let [cand {:foundation "1"
                :component 1
                :transport "UDP"
                :priority 2130706431
                :ip "192.168.1.10"
                :port 5000
                :type "host"
                :ufrag "ufrag123"}
          s (sdp/format-candidate cand)
          parsed (sdp/parse-candidate s)]
      (is (= "192.168.1.10" (:ip parsed)))
      (is (= 5000 (:port parsed)))
      (is (= "host" (:type parsed)))
      (is (= "1" (:foundation parsed)))
      (is (= 1 (:component parsed)))
      (is (= "UDP" (:transport parsed)))
      (is (= "ufrag123" (:ufrag parsed)))))

  (testing "Roundtrip srflx candidate with raddr and rport"
    (let [cand {:foundation "2"
                :component 1
                :transport "UDP"
                :priority 1694498815
                :ip "203.0.113.1"
                :port 5000
                :type "srflx"
                :raddr "192.168.1.10"
                :rport 5000}
          s (sdp/format-candidate cand)
          parsed (sdp/parse-candidate s)]
      (is (= "203.0.113.1" (:ip parsed)))
      (is (= 5000 (:port parsed)))
      (is (= "srflx" (:type parsed)))
      (is (= "192.168.1.10" (:raddr parsed)))
      (is (= 5000 (:rport parsed)))))

  (testing "Roundtrip relay candidate"
    (let [cand {:foundation "3"
                :component 1
                :transport "UDP"
                :priority 8421375
                :ip "198.51.100.5"
                :port 60000
                :type "relay"
                :raddr "203.0.113.1"
                :rport 5000}
          s (str "a=" (sdp/format-candidate cand))
          parsed (sdp/parse-candidate s)]
      (is (= "198.51.100.5" (:ip parsed)))
      (is (= 60000 (:port parsed)))
      (is (= "relay" (:type parsed))))))

(deftest test-ice-controlling-controlled-and-nomination
  (testing "make-binding-request with controlling role, tie-breaker, and USE-CANDIDATE"
    (let [buf (stun/make-binding-request "local-u" "remote-u" "password123456789012"
                                         {:role :controlling
                                          :tie-breaker 9876543210
                                          :use-candidate? true
                                          :priority 123456})
          peer (InetSocketAddress. "192.168.1.50" 6000)
          conn {:ice-pwd "password123456789012" :ice-ufrag "remote-u"}
          res (stun/handle-packet buf peer conn)]
      (is (some? (:response res)))
      (is (true? (:ice-controlling res)))
      (is (= 9876543210 (:tie-breaker res)))
      (is (true? (:use-candidate? res)))
      (is (= 123456 (:priority res)))
      (is (= "192.168.1.50:6000" (:prflx-address res)))))

  (testing "make-binding-request with controlled role"
    (let [buf (stun/make-binding-request "local-u" "remote-u" "password123456789012"
                                         {:role :controlled
                                          :tie-breaker 1122334455})
          peer (InetSocketAddress. "10.0.0.5" 7000)
          conn {:ice-pwd "password123456789012" :ice-ufrag "remote-u"}
          res (stun/handle-packet buf peer conn)]
      (is (some? (:response res)))
      (is (true? (:ice-controlled res)))
      (is (= 1122334455 (:tie-breaker res)))
      (is (= "10.0.0.5:7000" (:peer-reflexive-candidate res))))))

(deftest test-turn-long-term-credentials
  (testing "RFC 5389 §15.4 Long-Term Credential Key MD5 derivation"
    (let [key1 (turn/compute-long-term-key "alice" "example.org" "secret123")
          key2 (turn/compute-long-term-key "alice" "example.org" "secret123")
          key3 (turn/compute-long-term-key "bob" "example.org" "secret123")]
      (is (= 16 (alength ^bytes key1)))
      (is (java.util.Arrays/equals ^bytes key1 ^bytes key2))
      (is (not (java.util.Arrays/equals ^bytes key1 ^bytes key3))))))

(deftest test-turn-allocation-lifecycle
  (testing "Initial Allocate Request triggers 401 Unauthorized"
    (let [alloc-probe (turn/make-allocate-request "alice" nil nil nil)
          parsed-probe (turn/parse-turn-packet alloc-probe)]
      (is (= turn/METHOD_ALLOCATE_REQUEST (:msg-type parsed-probe)))
      (is (nil? (:realm parsed-probe)))
      (is (nil? (:nonce parsed-probe)))
      ;; Simulate TURN server responding with 401 challenge
      (let [tx-id (:tx-id parsed-probe)
            resp-401 (turn/make-allocate-error-response tx-id "turn.bitecho.org" "nonce-xyz-123")
            parsed-401 (turn/parse-turn-packet resp-401)]
        (is (= turn/METHOD_ALLOCATE_ERROR (:msg-type parsed-401)))
        (is (= 401 (:error-code parsed-401)))
        (is (= "turn.bitecho.org" (:realm parsed-401)))
        (is (= "nonce-xyz-123" (:nonce parsed-401))))))

  (testing "Authenticated Allocate Request and Success Response"
    (let [tx (byte-array 12)
          _ (dotimes [i 12] (aset tx i (byte (inc i))))
          alloc-req (turn/make-allocate-request "alice" "turn.bitecho.org" "secret123" "nonce-xyz-123"
                                                {:tx-id tx :lifetime 600})
          parsed-req (turn/parse-turn-packet alloc-req)]
      (is (= turn/METHOD_ALLOCATE_REQUEST (:msg-type parsed-req)))
      (is (= "turn.bitecho.org" (:realm parsed-req)))
      (is (= "nonce-xyz-123" (:nonce parsed-req)))
      (is (= 600 (:lifetime parsed-req)))

      ;; Server creates Allocate Success Response with XOR-RELAYED-ADDRESS
      (let [relayed (InetSocketAddress. "198.51.100.2" 49152)
            mapped (InetSocketAddress. "203.0.113.1" 54321)
            resp-ok (turn/make-allocate-success-response tx "alice" "turn.bitecho.org" "secret123" relayed mapped 600)
            parsed-ok (turn/parse-turn-packet resp-ok)]
        (is (= turn/METHOD_ALLOCATE_RESPONSE (:msg-type parsed-ok)))
        (is (= 600 (:lifetime parsed-ok)))
        (is (= "198.51.100.2" (get-in parsed-ok [:relayed-address :ip])))
        (is (= 49152 (get-in parsed-ok [:relayed-address :port])))))))

(deftest test-turn-permission-and-channel-bind
  (testing "CreatePermission and ChannelBind requests"
    (let [peer-addr (InetSocketAddress. "203.0.113.88" 9000)
          perm-req (turn/make-create-permission-request "alice" "turn.bitecho.org" "secret123" "nonce-1" peer-addr)
          parsed-perm (turn/parse-turn-packet perm-req)]
      (is (= turn/METHOD_CREATE_PERMISSION_REQUEST (:msg-type parsed-perm)))
      (is (= "203.0.113.88" (get-in parsed-perm [:peer-address :ip])))
      (is (= 9000 (get-in parsed-perm [:peer-address :port]))))

    (let [peer-addr (InetSocketAddress. "203.0.113.88" 9000)
          bind-req (turn/make-channel-bind-request "alice" "turn.bitecho.org" "secret123" "nonce-1" 0x4001 peer-addr)
          parsed-bind (turn/parse-turn-packet bind-req)]
      (is (= turn/METHOD_CHANNEL_BIND_REQUEST (:msg-type parsed-bind)))
      (is (= 0x4001 (:channel-number parsed-bind)))
      (is (= "203.0.113.88" (get-in parsed-bind [:peer-address :ip])))
      (is (= 9000 (get-in parsed-bind [:peer-address :port]))))))

(deftest test-turn-indications-and-channel-data-framing
  (testing "Send and Data Indications"
    (let [peer (InetSocketAddress. "192.0.2.1" 8080)
          payload (.getBytes "hello-relayed-world" "UTF-8")
          send-ind (turn/make-send-indication peer payload)
          parsed-send (turn/parse-turn-packet send-ind)]
      (is (= turn/METHOD_SEND_INDICATION (:msg-type parsed-send)))
      (is (= "192.0.2.1" (get-in parsed-send [:peer-address :ip])))
      (is (= 8080 (get-in parsed-send [:peer-address :port])))
      (is (java.util.Arrays/equals ^bytes payload ^bytes (:data parsed-send))))

    (let [peer (InetSocketAddress. "192.0.2.1" 8080)
          payload (.getBytes "incoming-relay-data" "UTF-8")
          data-ind (turn/make-data-indication peer payload)
          parsed-data (turn/parse-turn-packet data-ind)]
      (is (= turn/METHOD_DATA_INDICATION (:msg-type parsed-data)))
      (is (= "192.0.2.1" (get-in parsed-data [:peer-address :ip])))
      (is (= 8080 (get-in parsed-data [:peer-address :port])))
      (is (java.util.Arrays/equals ^bytes payload ^bytes (:data parsed-data)))))

  (testing "RFC 5766 §11 ChannelData framing"
    (let [payload (.getBytes "test-payload-bytes" "UTF-8")
          frame (turn/encode-channel-data 0x4005 payload)
          buf (ByteBuffer/wrap frame)]
      (is (turn/channel-data? buf))
      (let [decoded (turn/decode-channel-data buf)]
        (is (= 0x4005 (:channel-number decoded)))
        (is (= (alength payload) (:length decoded)))
        (is (java.util.Arrays/equals ^bytes payload ^bytes (:data decoded)))))))

(defn- bb->bytes [^ByteBuffer bb]
  (let [buf (byte-array (.remaining bb))]
    (.get (.duplicate bb) buf)
    buf))

(defn- pump-holepunch-or-turn
  [state-a state-b via-turn? condition? max-iterations start-time]
  (loop [a state-a
         b state-b
         i 0]
    (let [now-ms (+ start-time (* i 100))
          a-events (:app-events a [])
          b-events (:app-events b [])]
      (if (or (>= i max-iterations)
              (not (condition? a b)))
        [a b]
        (let [a-bytes (:network-out-bytes a [])
              b-bytes (:network-out-bytes b [])
              relay-frame (fn [sender-state peer-addr ^bytes raw]
                            (if via-turn?
                              (let [tc (:turn-client (:new-state sender-state))
                                    sent (turn/send-via-turn tc peer-addr raw)]
                                (first (:network-out sent)))
                              raw))
              b-rx (reduce (fn [res item]
                             (let [bb (if (map? item) (:packet item) item)
                                   peer-a (InetSocketAddress. "127.0.0.1" 5000)
                                   bytes (relay-frame a (InetSocketAddress. "127.0.0.1" 5001) (bb->bytes bb))
                                   out (dc/handle-receive (:new-state res) bytes now-ms peer-a)]
                               (-> out
                                   (dc/serialize-network-out)
                                   (update :app-events into (:app-events res []))
                                   (update :network-out-bytes into (:network-out-bytes res [])))))
                           (assoc b :network-out-bytes [] :app-events b-events)
                           a-bytes)
              a-rx (reduce (fn [res item]
                             (let [bb (if (map? item) (:packet item) item)
                                   peer-b (InetSocketAddress. "127.0.0.1" 5001)
                                   bytes (relay-frame b (InetSocketAddress. "127.0.0.1" 5000) (bb->bytes bb))
                                   out (dc/handle-receive (:new-state res) bytes now-ms peer-b)]
                               (-> out
                                   (dc/serialize-network-out)
                                   (update :app-events into (:app-events res []))
                                   (update :network-out-bytes into (:network-out-bytes res [])))))
                           (assoc a :network-out-bytes [] :app-events a-events)
                           b-bytes)
              a-time (reduce (fn [res [tid timer]]
                               (if (>= now-ms (:expires-at timer))
                                 (let [out (dc/handle-timeout (:new-state res) tid now-ms (:dtls/engine (:new-state res)))]
                                   (-> out
                                       (dc/serialize-network-out)
                                       (update :app-events into (:app-events res []))
                                       (update :network-out-bytes into (:network-out-bytes res []))))
                                 res))
                             a-rx
                             (:timers (:new-state a-rx)))
              b-time (reduce (fn [res [tid timer]]
                               (if (>= now-ms (:expires-at timer))
                                 (let [out (dc/handle-timeout (:new-state res) tid now-ms (:dtls/engine (:new-state res)))]
                                   (-> out
                                       (dc/serialize-network-out)
                                       (update :app-events into (:app-events res []))
                                       (update :network-out-bytes into (:network-out-bytes res []))))
                                 res))
                             b-rx
                             (:timers (:new-state b-rx)))]
          (recur a-time b-time (inc i)))))))

(defn- establish-turn-channel-for-peer
  "Runs the real TURN client state machine through Allocate -> 401 -> Auth Allocate -> Success -> ChannelBind."
  [username password peer-addr channel-num]
  (let [tc0 (turn/init-turn-client {:username username :password password :lifetime 600})
        s1 (turn/start-allocation tc0)
        req1 (turn/parse-turn-packet (first (:network-out s1)))
        r401 (turn/make-allocate-error-response (:tx-id req1) "turn.bitecho.org" "nonce-e2e")
        s2 (turn/step-turn-client (:new-state s1) r401)
        req2 (turn/parse-turn-packet (first (:network-out s2)))
        r-ok (turn/make-allocate-success-response (:tx-id req2) username "turn.bitecho.org" password
                                                  (InetSocketAddress. "198.51.100.1" 49152)
                                                  (InetSocketAddress. "203.0.113.1" 5000)
                                                  600)
        s3 (turn/step-turn-client (:new-state s2) r-ok)
        s4 (turn/request-channel-bind (:new-state s3) channel-num peer-addr)
        req-bind (turn/parse-turn-packet (first (:network-out s4)))
        r-bind (turn/make-channel-bind-success-response (:tx-id req-bind) username "turn.bitecho.org" password)
        s5 (turn/step-turn-client (:new-state s4) r-bind)]
    (:new-state s5)))

(deftest test-end-to-end-holepunch-and-turn-relay-datachannel
  (testing "End-to-end ICE candidate SDP exchange, STUN holepunching, and TURN ChannelData fallback establish DTLS+SCTP DataChannel"
    (doseq [via-turn? [false true]]
      (let [cand-a-sdp (sdp/format-candidate {:foundation "1" :component 1 :transport "UDP"
                                              :priority (sdp/calculate-candidate-priority (if via-turn? "relay" "srflx"))
                                              :ip "127.0.0.1" :port 5000
                                              :type (if via-turn? "relay" "srflx")
                                              :raddr "10.0.0.1" :rport 5000})
            cand-b-sdp (sdp/format-candidate {:foundation "2" :component 1 :transport "UDP"
                                              :priority (sdp/calculate-candidate-priority (if via-turn? "relay" "srflx"))
                                              :ip "127.0.0.1" :port 5001
                                              :type (if via-turn? "relay" "srflx")
                                              :raddr "10.0.0.2" :rport 5001})
            parsed-a (sdp/parse-candidate cand-a-sdp)
            parsed-b (sdp/parse-candidate cand-b-sdp)
            tc-a (when via-turn?
                   (establish-turn-channel-for-peer "alice" "secretA" (InetSocketAddress. "127.0.0.1" 5001) 0x4001))
            tc-b (when via-turn?
                   (establish-turn-channel-for-peer "bob" "secretB" (InetSocketAddress. "127.0.0.1" 5000) 0x4001))
            client-a (dc/create-connection {:ice-ufrag "Alice" :ice-pwd "pwdA-123456789012345678"
                                            :remote-ice-ufrag "Bob" :remote-ice-pwd "pwdB-123456789012345678"
                                            :ice-lite? false} true)
            client-b (dc/create-connection {:ice-ufrag "Bob" :ice-pwd "pwdB-123456789012345678"
                                            :remote-ice-ufrag "Alice" :remote-ice-pwd "pwdA-123456789012345678"
                                            :ice-lite? false} false)
            client-a (-> client-a
                         (cond-> tc-a (assoc :turn-client tc-a))
                         (assoc :remote-fingerprint (:fingerprint (:cert-data client-b)))
                         (assoc :remote-candidates [(str (:ip parsed-b) ":" (:port parsed-b))])
                         (assoc-in [:timers :stun/keepalive :expires-at] 0))
            client-b (-> client-b
                         (cond-> tc-b (assoc :turn-client tc-b))
                         (assoc :remote-fingerprint (:fingerprint (:cert-data client-a)))
                         (assoc :remote-candidates [(str (:ip parsed-a) ":" (:port parsed-a))])
                         (assoc-in [:timers :stun/keepalive :expires-at] 0))
            now-ms 1000000
            init-b (-> (dc/handle-timeout client-b :stun/keepalive now-ms nil) (dc/serialize-network-out))
            init-a (-> (dc/handle-timeout client-a :stun/keepalive now-ms nil) (dc/serialize-network-out))
            _ (dtls/begin-handshake! (:dtls/engine client-a))
            _ (dtls/begin-handshake! (:dtls/engine client-b))
            init-a (-> (dc/handle-timeout (:new-state init-a) :dtls/flight-timeout now-ms (:dtls/engine (:new-state init-a)))
                       (dc/serialize-network-out)
                       (update :app-events into (:app-events init-a []))
                       (update :network-out-bytes into (:network-out-bytes init-a [])))
            [conn-a conn-b] (pump-holepunch-or-turn
                             init-a init-b via-turn?
                             (fn [a b] (not (and (= :connected (:ice-connection-state (:new-state a)))
                                                 (= :connected (:ice-connection-state (:new-state b)))
                                                 (= :established (:state (:new-state a)))
                                                 (= :established (:state (:new-state b))))))
                             300 now-ms)]
        (is (= :connected (:ice-connection-state (:new-state conn-a))))
        (is (= :connected (:ice-connection-state (:new-state conn-b))))
        (is (= :established (:state (:new-state conn-a))))
        (is (= :established (:state (:new-state conn-b))))
        (let [payload-str (if via-turn? "Holepunch fallback via TURN ChannelData!" "Direct STUN/ICE UDP Holepunch!")
              send-res (-> (dc/send-data (:new-state conn-a) (.getBytes payload-str "UTF-8") 0 :webrtc/string (+ now-ms 5000))
                           (dc/serialize-network-out))
              a-sent (-> conn-a
                         (assoc :new-state (:new-state send-res))
                         (update :network-out-bytes into (:network-out-bytes send-res [])))
              [_ final-b] (pump-holepunch-or-turn
                           a-sent conn-b via-turn?
                           (fn [_a b] (not-any? #(= :on-message (:type %)) (:app-events b)))
                           50 (+ now-ms 5000))
              msg-ev (first (filter #(= :on-message (:type %)) (:app-events final-b)))]
          (is (some? msg-ev))
          (is (= payload-str (String. ^bytes (:payload msg-ev) "UTF-8"))))))))

(deftest test-unauthenticated-requests-non-nil
  (testing "Unauthenticated refresh, create-permission, and channel-bind return non-nil ByteBuffer"
    (let [ref (turn/make-refresh-request nil nil nil nil 600)
          perm (turn/make-create-permission-request nil nil nil nil (InetSocketAddress. "1.2.3.4" 5000))
          bind (turn/make-channel-bind-request nil nil nil nil 0x4001 (InetSocketAddress. "1.2.3.4" 5000))]
      (is (instance? ByteBuffer ref))
      (is (instance? ByteBuffer perm))
      (is (instance? ByteBuffer bind))
      (is (= turn/METHOD_REFRESH_REQUEST (:msg-type (turn/parse-turn-packet ref))))
      (is (= turn/METHOD_CREATE_PERMISSION_REQUEST (:msg-type (turn/parse-turn-packet perm))))
      (is (= turn/METHOD_CHANNEL_BIND_REQUEST (:msg-type (turn/parse-turn-packet bind)))))))

(deftest test-turn-client-state-machine-full-lifecycle
  (testing "Full TURN client state machine: unauth alloc -> 401 challenge -> auto retry -> alloc success -> permission -> channel bind -> send"
    (let [cli0 (turn/init-turn-client {:username "alice" :password "secret123" :lifetime 600})
          _ (is (= :idle (:state cli0)))
          ;; 1. Start allocation (unauthenticated)
          alloc-step (turn/start-allocation cli0)
          cli1 (:new-state alloc-step)
          alloc-pkt (first (:network-out alloc-step))]
      (is (= :allocating (:state cli1)))
      (is (instance? ByteBuffer alloc-pkt))
      (let [parsed-alloc (turn/parse-turn-packet alloc-pkt)]
        (is (= turn/METHOD_ALLOCATE_REQUEST (:msg-type parsed-alloc)))
        ;; 2. Server responds with 401 challenge
        (let [resp-401 (turn/make-allocate-error-response (:tx-id parsed-alloc) "turn.bitecho.org" "nonce-xyz-999")
              step-401 (turn/step-turn-client cli1 resp-401)
              cli2 (:new-state step-401)
              retry-pkt (first (:network-out step-401))
              retry-evt (first (:events step-401))]
          (is (= :allocating-authenticated (:state cli2)))
          (is (= "turn.bitecho.org" (:realm cli2)))
          (is (= "nonce-xyz-999" (:nonce cli2)))
          (is (= :turn-challenge-retry (:type retry-evt)))
          (is (instance? ByteBuffer retry-pkt))
          ;; 3. Server responds with Allocate Success (with HMAC)
          (let [parsed-retry (turn/parse-turn-packet retry-pkt)
                relayed (InetSocketAddress. "198.51.100.10" 49160)
                mapped (InetSocketAddress. "203.0.113.50" 54321)
                resp-ok (turn/make-allocate-success-response (:tx-id parsed-retry) "alice" "turn.bitecho.org" "secret123" relayed mapped 600)
                ;; First test: tampered HMAC is rejected!
                tampered (let [arr (byte-array (.remaining resp-ok))
                               _ (.get (.duplicate resp-ok) arr)]
                           (aset arr 15 (unchecked-byte (bit-xor (int (aget arr 15)) 0xff)))
                           arr)
                tampered-res (turn/step-turn-client cli2 tampered)]
            (is (= :error (:state (:new-state tampered-res))))
            (is (= :turn-auth-failed (:type (first (:events tampered-res)))))

            ;; Legitimate Allocate Success
            (let [step-alloc-ok (turn/step-turn-client cli2 resp-ok)
                  cli3 (:new-state step-alloc-ok)
                  alloc-evt (first (:events step-alloc-ok))]
              (is (= :allocated (:state cli3)))
              (is (= :turn-allocated (:type alloc-evt)))
              (is (= "198.51.100.10" (get-in cli3 [:relayed-address :ip])))

              ;; 4. Permission creation
              (let [peer-addr (InetSocketAddress. "192.0.2.77" 9999)
                    ;; Sending to unpermitted peer fails closed
                    pre-send (turn/send-via-turn cli3 peer-addr (.getBytes "data" "UTF-8"))
                    _ (is (false? (:ok? pre-send)))
                    _ (is (= :no-permission (:error pre-send)))
                    perm-step (turn/request-permission cli3 peer-addr)
                    cli4 (:new-state perm-step)
                    perm-pkt (first (:network-out perm-step))
                    parsed-perm (turn/parse-turn-packet perm-pkt)
                    resp-perm (turn/make-create-permission-success-response (:tx-id parsed-perm) "alice" "turn.bitecho.org" "secret123")
                    step-perm-ok (turn/step-turn-client cli4 resp-perm)
                    cli5 (:new-state step-perm-ok)]
                (is (= :turn-permission-created (:type (first (:events step-perm-ok)))))
                (is (contains? (:permissions cli5) "192.0.2.77"))

                ;; 5. Send via TURN without channel binding uses Send Indication
                (let [send-res (turn/send-via-turn cli5 peer-addr (.getBytes "hello-peer" "UTF-8"))]
                  (is (true? (:ok? send-res)))
                  (let [parsed-ind (turn/parse-turn-packet (first (:network-out send-res)))]
                    (is (= turn/METHOD_SEND_INDICATION (:msg-type parsed-ind)))))

                ;; 6. Channel binding
                (let [bind-step (turn/request-channel-bind cli5 0x4002 peer-addr)
                      cli6 (:new-state bind-step)
                      bind-pkt (first (:network-out bind-step))
                      parsed-bind (turn/parse-turn-packet bind-pkt)
                      resp-bind (turn/make-channel-bind-success-response (:tx-id parsed-bind) "alice" "turn.bitecho.org" "secret123")
                      step-bind-ok (turn/step-turn-client cli6 resp-bind)
                      cli7 (:new-state step-bind-ok)]
                  (is (= :channel-bound (:state cli7)))
                  (is (= :turn-channel-bound (:type (first (:events step-bind-ok)))))
                  (is (= peer-addr (get-in cli7 [:channels 0x4002])))

                  ;; 7. Send via TURN with bound channel uses ChannelData
                  (let [send-ch (turn/send-via-turn cli7 peer-addr (.getBytes "fast-channel-data" "UTF-8"))]
                    (is (true? (:ok? send-ch)))
                    (let [ch-frame (first (:network-out send-ch))]
                      (is (turn/channel-data? ch-frame))
                      (let [decoded (turn/decode-channel-data ch-frame)]
                        (is (= 0x4002 (:channel-number decoded)))
                        (is (= "fast-channel-data" (String. ^bytes (:data decoded) "UTF-8"))))))

                  ;; 8. Receiving ChannelData from peer
                  (let [incoming-ch (turn/encode-channel-data 0x4002 (.getBytes "inbound-msg" "UTF-8"))
                        rx-step (turn/step-turn-client cli7 incoming-ch)
                        rx-evt (first (:events rx-step))]
                    (is (= :turn-data (:type rx-evt)))
                    (is (= "inbound-msg" (String. ^bytes (:data rx-evt) "UTF-8"))))

                  ;; 9. Receiving ChannelData for unbound channel drops frame
                  (let [unbound-ch (turn/encode-channel-data 0x4009 (.getBytes "unbound" "UTF-8"))
                        drop-step (turn/step-turn-client cli7 unbound-ch)
                        drop-evt (first (:events drop-step))]
                    (is (= :turn-drop (:type drop-evt)))
                    (is (= :unbound-channel (:reason drop-evt)))))))))))))

(deftest test-ice-role-conflict-and-nomination-in-core
  (testing "resolve-role-conflict logic"
    ;; Both controlling: higher tie-breaker sends 487 error, lower switches to controlled
    (let [c1 (stun/resolve-role-conflict :controlling 100 true false 50)
          c2 (stun/resolve-role-conflict :controlling 50 true false 100)]
      (is (= 487 (:error-code c1)))
      (is (= :controlling (:new-role c1)))
      (is (true? (:switched-role? c2)))
      (is (= :controlled (:new-role c2))))
    ;; Both controlled: higher tie-breaker switches to controlling, lower sends 487 error
    (let [d1 (stun/resolve-role-conflict :controlled 50 false true 100)
          d2 (stun/resolve-role-conflict :controlled 100 false true 50)]
      (is (= 487 (:error-code d1)))
      (is (= :controlled (:new-role d1)))
      (is (true? (:switched-role? d2)))
      (is (= :controlling (:new-role d2)))))

  (testing "core/handle-receive STUN nomination, prflx discovery, and role switching"
    (let [state0 (dc/create-connection {:ice-ufrag "local-u"
                                        :ice-pwd "local-pwd-123456789012"
                                        :remote-ice-ufrag "remote-u"
                                        :remote-ice-pwd "remote-pwd-123456789012"
                                        :ice-role :controlled
                                        :ice-tie-breaker 1000} false)
          ;; Incoming Binding Request with USE-CANDIDATE and remote tie-breaker 2000
          req-buf (stun/make-binding-request "remote-u" "local-u" "local-pwd-123456789012"
                                             {:role :controlling
                                              :tie-breaker 2000
                                              :use-candidate? true
                                              :priority 2130706431})
          peer (InetSocketAddress. "198.51.100.99" 7777)
          res (dc/handle-receive state0 (bb->bytes req-buf) 1000 peer)]
      ;; Response generated
      (is (seq (:network-out res)))
      ;; Peer-reflexive candidate added to remote-candidates and seen-candidates
      (is (contains? (:seen-candidates (:new-state res)) "198.51.100.99:7777"))
      (is (some #{"198.51.100.99:7777"} (:remote-candidates (:new-state res))))
      ;; Nominated pair is populated on new-state
      (let [nom (:nominated-pair (:new-state res))]
        (is (some? nom))
        (is (= "198.51.100.99:7777" (:candidate nom)))
        (is (true? (:nominated? nom)))
        (is (true? (:nominated? (:new-state res)))))
      ;; Candidate nomination event emitted
      (is (some #(= :on-ice-candidate-nominated (:type %)) (:app-events res))))))

(deftest test-turn-expiry-and-refresh
  (testing "Allocation tracks refresh-at-ms (80% lifetime), emits Refresh Request, and expires when unrefreshed"
    (let [cli0 (turn/init-turn-client {:username "alice" :password "secret123" :lifetime 100})
          s1 (turn/start-allocation cli0)
          req1 (turn/parse-turn-packet (first (:network-out s1)))
          r401 (turn/make-allocate-error-response (:tx-id req1) "turn.bitecho.org" "nonce-exp")
          s2 (turn/step-turn-client (:new-state s1) r401 1000)
          req2 (turn/parse-turn-packet (first (:network-out s2)))
          r-ok (turn/make-allocate-success-response (:tx-id req2) "alice" "turn.bitecho.org" "secret123"
                                                    (InetSocketAddress. "198.51.100.10" 49160)
                                                    (InetSocketAddress. "203.0.113.50" 54321)
                                                    100)
          s3 (turn/step-turn-client (:new-state s2) r-ok 1000)
          cli-alloc (:new-state s3)]
      (is (= :allocated (:state cli-alloc)))
      (is (= 1000 (:allocated-at-ms cli-alloc)))
      (is (= 101000 (:expires-at-ms cli-alloc)))
      (is (= 81000 (:refresh-at-ms cli-alloc)))

      ;; Before refresh-at-ms: no refresh emitted
      (let [chk-early (turn/check-turn-expiry cli-alloc 50000)]
        (is (empty? (:network-out chk-early)))
        (is (empty? (:events chk-early))))

      ;; At 81000ms (80% of 100s lifetime): Refresh Request emitted
      (let [chk-ref (turn/check-turn-expiry cli-alloc 81000)
            ref-pkt (first (:network-out chk-ref))
            parsed-ref (turn/parse-turn-packet ref-pkt)]
        (is (= 1 (count (:network-out chk-ref))))
        (is (= turn/METHOD_REFRESH_REQUEST (:msg-type parsed-ref)))
        (is (= :turn-refresh-scheduled (:type (first (:events chk-ref)))))

        ;; Server responds with Refresh Success (lifetime 200s) at t=82000ms
        (let [r-ref (turn/make-refresh-success-response (:tx-id parsed-ref) "alice" "turn.bitecho.org" "secret123" 200)
              s-ref (turn/step-turn-client (:new-state chk-ref) r-ref 82000)
              cli-refreshed (:new-state s-ref)]
          (is (= :turn-refreshed (:type (first (:events s-ref)))))
          (is (= 282000 (:expires-at-ms cli-refreshed)))
          (is (= 242000 (:refresh-at-ms cli-refreshed)))

          ;; If Refresh Request at 81000ms was lost in flight, check-turn-expiry retries after refresh-rto-ms (default 5000ms)
          (let [retry-ref (turn/check-turn-expiry (:new-state chk-ref) 87000)]
            (is (= 1 (count (:network-out retry-ref))))
            (is (= turn/METHOD_REFRESH_REQUEST (:msg-type (turn/parse-turn-packet (first (:network-out retry-ref)))))))

          ;; If unrefreshed past expires-at-ms (282000ms): transitions to :expired
          (let [chk-exp (turn/check-turn-expiry cli-refreshed 282000)
                cli-exp (:new-state chk-exp)]
            (is (= :expired (:state cli-exp)))
            (is (= :turn-expired (:type (first (:events chk-exp)))))
            (is (false? (:ok? (turn/send-via-turn cli-exp (InetSocketAddress. "192.0.2.1" 5000) (.getBytes "nope" "UTF-8")))))))))))

(deftest test-turn-error-bounds-and-drops
  (testing "Repeated 401 is bounded to :max-auth-retries (default 1, configurable > 1), fatal errors transition to :error, per-peer errors preserve allocation, and malformed/unknown packets increment dropped-frames"
    (let [cli0 (turn/init-turn-client {:username "alice" :password "wrong-pass" :lifetime 600})
          s1 (turn/start-allocation cli0)
          req1 (turn/parse-turn-packet (first (:network-out s1)))
          r401-1 (turn/make-allocate-error-response (:tx-id req1) "turn.bitecho.org" "nonce-1")
          s2 (turn/step-turn-client (:new-state s1) r401-1 1000)
          req2 (turn/parse-turn-packet (first (:network-out s2)))
          ;; Second 401 in response to authenticated retry must NOT loop forever when max-auth-retries=1
          r401-2 (turn/make-allocate-error-response (:tx-id req2) "turn.bitecho.org" "nonce-2")
          s3 (turn/step-turn-client (:new-state s2) r401-2 1100)]
      (is (= 1 (count (:network-out s2))))
      (is (empty? (:network-out s3)))
      (is (= :error (:state (:new-state s3))))
      (is (= :turn-auth-retry-exhausted (:last-error (:new-state s3))))
      (is (= :turn-error (:type (first (:events s3)))))
      (is (= :turn-auth-retry-exhausted (:reason (first (:events s3))))))

    (testing ":max-auth-retries > 1 permits stale-nonce re-challenge before exhausting"
      (let [cli0 (turn/init-turn-client {:username "alice" :password "secret123" :max-auth-retries 2})
            s1 (turn/start-allocation cli0)
            req1 (turn/parse-turn-packet (first (:network-out s1)))
            r401-1 (turn/make-allocate-error-response (:tx-id req1) "turn.bitecho.org" "nonce-1")
            s2 (turn/step-turn-client (:new-state s1) r401-1 1000)
            req2 (turn/parse-turn-packet (first (:network-out s2)))
            r401-2 (turn/make-allocate-error-response (:tx-id req2) "turn.bitecho.org" "nonce-2")
            s3 (turn/step-turn-client (:new-state s2) r401-2 1100)
            req3 (turn/parse-turn-packet (first (:network-out s3)))
            r401-3 (turn/make-allocate-error-response (:tx-id req3) "turn.bitecho.org" "nonce-3")
            s4 (turn/step-turn-client (:new-state s3) r401-3 1200)]
        (is (= 1 (count (:network-out s2))))
        (is (= 1 (count (:network-out s3))))
        (is (= 2 (:auth-retries (:new-state s3))))
        (is (empty? (:network-out s4)))
        (is (= :error (:state (:new-state s4))))))

    (testing "Non-401 server error on Allocate surfaces :turn-error and transitions to :error, whereas per-peer CreatePermission error preserves :allocated state"
      (let [cli0 (turn/init-turn-client {:username "alice" :password "secret123"})
            s1 (turn/start-allocation cli0)
            req1 (turn/parse-turn-packet (first (:network-out s1)))
            r437 (turn/make-turn-error-response turn/METHOD_ALLOCATE_ERROR (:tx-id req1) 437)
            s2 (turn/step-turn-client (:new-state s1) r437 1000)]
        (is (= :error (:state (:new-state s2))))
        (is (= :turn-error (:type (first (:events s2)))))
        (is (= 437 (:error-code (first (:events s2))))))
      (let [cli-alloc (-> (turn/init-turn-client {:username "alice" :password "secret123" :realm "turn.bitecho.org" :nonce "n1"})
                          (assoc :state :allocated))
            p-res (turn/request-permission cli-alloc "192.0.2.99:5000")
            p-req (turn/parse-turn-packet (first (:network-out p-res)))
            r403 (turn/make-turn-error-response turn/METHOD_CREATE_PERMISSION_ERROR (:tx-id p-req) 403)
            s-err (turn/step-turn-client (:new-state p-res) r403 1000)]
        (is (= :allocated (:state (:new-state s-err))))
        (is (= :turn-error (:type (first (:events s-err)))))
        (is (= 403 (:error-code (first (:events s-err)))))))

    (testing "Malformed packet and unexpected STUN/TURN message type emit counted :turn-drop"
      (let [cli0 (turn/init-turn-client {:username "alice" :password "secret123"})
            bad-res (turn/step-turn-client cli0 (byte-array [1 2 3]) 1000)
            stun-req (stun/make-simple-binding-request)
            unexp-res (turn/step-turn-client (:new-state bad-res) stun-req 1000)]
        (is (= 1 (:dropped-frames (:new-state bad-res))))
        (is (= :parse-failed (:reason (first (:events bad-res)))))
        (is (= 2 (:dropped-frames (:new-state unexp-res))))
        (is (= :unexpected-msg-type (:reason (first (:events unexp-res)))))))

    (testing "401/438 stale-nonce challenge retry on Refresh, CreatePermission, and ChannelBind + terminal :error/:closed timer disarm (R4-L1, R3-L7)"
      (let [cli-alloc (-> (turn/init-turn-client {:username "alice" :password "secret123" :realm "turn.bitecho.org" :nonce "nonce-old"})
                          (assoc :state :allocated))
            ;; 1. Refresh 438 stale-nonce challenge -> retries Refresh with new nonce -> 200 resets :auth-retries to 0
            ref1 (turn/request-refresh cli-alloc 300 {:now-ms 1000})
            ref1-pkt (turn/parse-turn-packet (first (:network-out ref1)))
            r438-ref (turn/make-turn-error-response turn/METHOD_REFRESH_ERROR (:tx-id ref1-pkt) 438 {:realm "turn.bitecho.org" :nonce "nonce-fresh-1"})
            ref-retry (turn/step-turn-client (:new-state ref1) r438-ref 1100)
            ref2-raw (first (:network-out ref-retry))
            ref2-pkt (turn/parse-turn-packet ref2-raw)
            r200-ref (turn/make-refresh-success-response (:tx-id ref2-pkt) "alice" "turn.bitecho.org" "secret123" 300)
            ref-ok (turn/step-turn-client (:new-state ref-retry) r200-ref 1200)
            ;; 2. CreatePermission 438 challenge -> retries CreatePermission with new nonce -> 200 resets :auth-retries to 0
            perm1 (turn/request-permission (:new-state ref-ok) "192.0.2.55:5000")
            perm1-pkt (turn/parse-turn-packet (first (:network-out perm1)))
            r438-perm (turn/make-turn-error-response turn/METHOD_CREATE_PERMISSION_ERROR (:tx-id perm1-pkt) 438 {:realm "turn.bitecho.org" :nonce "nonce-fresh-2"})
            perm-retry (turn/step-turn-client (:new-state perm1) r438-perm 1300)
            perm2-raw (first (:network-out perm-retry))
            perm2-pkt (turn/parse-turn-packet perm2-raw)
            r200-perm (turn/make-create-permission-success-response (:tx-id perm2-pkt) "alice" "turn.bitecho.org" "secret123")
            perm-ok (turn/step-turn-client (:new-state perm-retry) r200-perm 1400)
            ;; 3. ChannelBind 401 challenge -> retries ChannelBind with new nonce
            bind1 (turn/request-channel-bind (:new-state perm-ok) 0x4001 "192.0.2.55:5000")
            bind1-pkt (turn/parse-turn-packet (first (:network-out bind1)))
            r401-bind (turn/make-turn-error-response turn/METHOD_CHANNEL_BIND_ERROR (:tx-id bind1-pkt) 401 {:realm "turn.bitecho.org" :nonce "nonce-fresh-3"})
            bind-retry (turn/step-turn-client (:new-state bind1) r401-bind 1500)
            bind2-raw (first (:network-out bind-retry))
            bind2-pkt (turn/parse-turn-packet bind2-raw)]
        (is (= turn/METHOD_REFRESH_REQUEST (:msg-type ref2-pkt)))
        (is (true? (turn/verify-turn-message-integrity ref2-raw "alice" "turn.bitecho.org" "secret123")))
        (is (= :refresh (:action (first (:events ref-retry)))))
        (is (= 0 (:auth-retries (:new-state ref-ok))))
        (is (= turn/METHOD_CREATE_PERMISSION_REQUEST (:msg-type perm2-pkt)))
        (is (true? (turn/verify-turn-message-integrity perm2-raw "alice" "turn.bitecho.org" "secret123")))
        (is (= 0 (:auth-retries (:new-state perm-ok))))
        (is (= turn/METHOD_CHANNEL_BIND_REQUEST (:msg-type bind2-pkt)))
        (is (true? (turn/verify-turn-message-integrity bind2-raw "alice" "turn.bitecho.org" "secret123"))))

      ;; Terminal :error, :closed, and :expired disarm :turn/refresh timer; :allocated schedules at :refresh-at-ms
      (let [conn0 (dc/create-connection {:turn-config {:server-addr "127.0.0.1:3478" :username "u" :password "p"}} true)
            conn-err (assoc-in conn0 [:turn-client :state] :error)
            after-err (dc/handle-timeout conn-err :turn/refresh 2000 nil)
            conn-closed (assoc-in conn0 [:turn-client :state] :closed)
            after-closed (dc/handle-timeout conn-closed :turn/refresh 2000 nil)
            conn-expired (assoc-in conn0 [:turn-client :state] :expired)
            after-expired (dc/handle-timeout conn-expired :turn/refresh 2000 nil)
            conn-alloc (-> conn0
                           (assoc-in [:turn-client :state] :allocated)
                           (assoc-in [:turn-client :refresh-at-ms] 480000)
                           (assoc-in [:turn-client :expires-at-ms] 600000))
            after-alloc (dc/handle-timeout conn-alloc :turn/refresh 2000 nil)]
        (is (nil? (get-in (:new-state after-err) [:timers :turn/refresh])))
        (is (nil? (get-in (:new-state after-closed) [:timers :turn/refresh])))
        (is (nil? (get-in (:new-state after-expired) [:timers :turn/refresh])))
        (is (= 480000 (get-in (:new-state after-alloc) [:timers :turn/refresh :expires-at])))))))

(deftest test-outbound-use-candidate-and-nomination-policy
  (testing "Outbound STUN checks emit USE-CANDIDATE under :aggressive policy and withhold until :nominate-candidate under :regular policy"
    (let [conn-aggr (dc/create-connection {:ice-ufrag "local-u"
                                           :ice-pwd "local-pwd-123456789012"
                                           :remote-ice-ufrag "remote-u"
                                           :remote-ice-pwd "remote-pwd-123456789012"
                                           :remote-candidates [{:ip "127.0.0.1" :port 5001}]
                                           :nomination-policy :aggressive}
                                          true)
          ka-aggr (dc/handle-timeout conn-aggr :stun/keepalive 1000 nil)
          pkt-aggr (:packet (first (:network-out ka-aggr)))
          parsed-aggr (stun/handle-packet (.duplicate ^ByteBuffer pkt-aggr)
                                          (InetSocketAddress. "127.0.0.1" 5000)
                                          {:ice-ufrag "remote-u" :ice-pwd "remote-pwd-123456789012"})]
      (is (true? (:use-candidate? parsed-aggr)))
      (is (true? (:ice-controlling parsed-aggr))))

    (let [conn-reg (dc/create-connection {:ice-ufrag "local-u"
                                          :ice-pwd "local-pwd-123456789012"
                                          :remote-ice-ufrag "remote-u"
                                          :remote-ice-pwd "remote-pwd-123456789012"
                                          :remote-candidates [{:ip "127.0.0.1" :port 5001}]
                                          :nomination-policy :regular}
                                         true)
          ka-reg (dc/handle-timeout conn-reg :stun/keepalive 1000 nil)
          pkt-reg (:packet (first (:network-out ka-reg)))
          peer-conn {:ice-ufrag "remote-u" :ice-pwd "remote-pwd-123456789012"}
          parsed-reg (stun/handle-packet (.duplicate ^ByteBuffer pkt-reg)
                                         (InetSocketAddress. "127.0.0.1" 5000)
                                         peer-conn)
          resp-buf (:response parsed-reg)
          rx-before-nom (dc/handle-receive (:new-state ka-reg) (bb->bytes resp-buf) 1100 (InetSocketAddress. "127.0.0.1" 5001))]
      ;; Regular policy does NOT set USE-CANDIDATE or nominate before :nominate-candidate event
      (is (nil? (:use-candidate? parsed-reg)))
      (is (false? (:nominated? (:new-state rx-before-nom))))

      ;; Trigger :nominate-candidate event
      (let [nom-ev (dc/handle-event (:new-state rx-before-nom) {:type :nominate-candidate} 1200)
            pkt-nom (:packet (first (:network-out nom-ev)))
            parsed-nom (stun/handle-packet (.duplicate ^ByteBuffer pkt-nom)
                                           (InetSocketAddress. "127.0.0.1" 5000)
                                           peer-conn)
            rx-after-nom (dc/handle-receive (:new-state nom-ev) (bb->bytes (:response parsed-nom)) 1300 (InetSocketAddress. "127.0.0.1" 5001))]
        (is (true? (:use-candidate? parsed-nom)))
        (is (true? (:nominated? (:new-state rx-after-nom))))
        (is (false? (:nominate-on-next-check? (:new-state rx-after-nom))))
        (is (some #(= :on-ice-candidate-nominated (:type %)) (:app-events rx-after-nom)))
        ;; Subsequent keepalive in :regular mode must NOT continue emitting USE-CANDIDATE
        (let [ka-after (dc/handle-timeout (:new-state rx-after-nom) :stun/keepalive 1400 nil)
              pkt-after (:packet (first (:network-out ka-after)))
              parsed-after (stun/handle-packet (.duplicate ^ByteBuffer pkt-after)
                                               (InetSocketAddress. "127.0.0.1" 5000)
                                               peer-conn)]
          (is (nil? (:use-candidate? parsed-after))))))))

(deftest test-turn-default-relay-and-fail-closed-drop
  (testing "Providing :turn-config enables :use-turn-relay? by default and drops unpermitted outbound packets instead of leaking direct traffic"
    (let [srv (InetSocketAddress. "127.0.0.1" 3478)
          peer (InetSocketAddress. "127.0.0.1" 5001)
          c1 (dc/create-connection {:ice-ufrag "a" :ice-pwd "pwd-a-12345678901234"
                                    :remote-ice-ufrag "b" :remote-ice-pwd "pwd-b-12345678901234"
                                    :remote-candidates [{:ip "127.0.0.1" :port 5001}]
                                    :turn-config {:username "u" :password "p" :server-addr srv}}
                                   true)]
      (is (true? (:use-turn-relay? c1)))
      ;; With allocation active and permission present, outbound keepalive is encapsulated to TURN server
      (let [c-perm (assoc c1 :turn-client {:state :allocated
                                           :server-addr srv
                                           :permissions #{"127.0.0.1"}
                                           :channels {}
                                           :peer->channel {}
                                           :pending-tx {}
                                           :dropped-frames 0})
            out-perm (dc/serialize-network-out (dc/handle-timeout c-perm :stun/keepalive 1000 nil))]
        (is (= 1 (count (:network-out-bytes out-perm))))
        (is (= srv (:target (first (:network-out-bytes out-perm))))))
      ;; With allocation active but NO permission for peer, outbound packet is dropped (fail-closed) with :turn-drop
      (let [c-noperm (assoc c1 :turn-client {:state :allocated
                                             :server-addr srv
                                             :permissions #{}
                                             :channels {}
                                             :peer->channel {}
                                             :pending-tx {}
                                             :dropped-frames 0})
            out-noperm (dc/serialize-network-out (dc/handle-timeout c-noperm :stun/keepalive 1000 nil))]
        (is (empty? (:network-out-bytes out-noperm)))
        (is (= 1 (get-in out-noperm [:new-state :turn-client :dropped-frames])))
        (is (= :no-permission (:reason (first (filter #(= (:type %) :turn-drop) (:app-events out-noperm))))))
        (is (= peer (:peer-address (first (filter #(= (:type %) :turn-drop) (:app-events out-noperm))))))))))

(deftest test-live-udp-mock-turn-server-relay
  (testing "Live UDP DatagramChannel mock TURN server handles 401 -> Allocate -> CreatePermission -> ChannelBind -> Refresh -> ChannelData relay via core/api"
    (let [server-ch (doto (DatagramChannel/open)
                      (.configureBlocking false)
                      (.bind (InetSocketAddress. "127.0.0.1" 0)))
          client-ch (doto (DatagramChannel/open)
                      (.configureBlocking false)
                      (.bind (InetSocketAddress. "127.0.0.1" 0)))
          peer-ch (doto (DatagramChannel/open)
                    (.configureBlocking false)
                    (.bind (InetSocketAddress. "127.0.0.1" 0)))
          server-port (.getPort ^InetSocketAddress (.getLocalAddress server-ch))
          client-port (.getPort ^InetSocketAddress (.getLocalAddress client-ch))
          peer-port (.getPort ^InetSocketAddress (.getLocalAddress peer-ch))
          server-addr (InetSocketAddress. "127.0.0.1" server-port)
          client-addr (InetSocketAddress. "127.0.0.1" client-port)
          peer-addr (InetSocketAddress. "127.0.0.1" peer-port)
          running? (atom true)
          server-log (atom [])
          peer-received (promise)
          client-received (promise)
          turn-events (atom [])
          ;; Mock TURN server loop on real loopback UDP socket
          server-fut (future
                       (let [buf (ByteBuffer/allocate 65536)
                             bound-channels (atom {})]
                         (while @running?
                           (.clear buf)
                           (if-let [sender (.receive server-ch buf)]
                             (do
                               (.flip buf)
                               (let [raw (bb->bytes buf)]
                                 (if (turn/channel-data? raw)
                                   (let [{:keys [channel-number data]} (turn/decode-channel-data raw)
                                         target-peer (get @bound-channels channel-number peer-addr)]
                                     (swap! server-log conj [:channel-data-from-client channel-number])
                                     (.send server-ch (ByteBuffer/wrap data) target-peer))
                                   (if (= (.getPort ^InetSocketAddress sender) peer-port)
                                     ;; Traffic from peer -> wrap in ChannelData 0x4000 back to client
                                     (let [frame (turn/encode-channel-data 0x4000 raw)]
                                       (swap! server-log conj [:UDP-from-peer->channel-data 0x4000])
                                       (.send server-ch (ByteBuffer/wrap frame) client-addr))
                                     ;; TURN control traffic from client
                                     (when-let [parsed (turn/parse-turn-packet (ByteBuffer/wrap raw))]
                                       (swap! server-log conj [(:msg-type parsed) (some? (:nonce parsed))])
                                       (cond
                                         (and (= (:msg-type parsed) turn/METHOD_ALLOCATE_REQUEST)
                                              (nil? (:nonce parsed)))
                                         (let [resp (turn/make-allocate-error-response (:tx-id parsed) "turn.bitecho.org" "udp-nonce-1")]
                                           (.send server-ch resp sender))

                                         (and (= (:msg-type parsed) turn/METHOD_ALLOCATE_REQUEST)
                                              (:nonce parsed))
                                         (let [resp (turn/make-allocate-success-response
                                                     (:tx-id parsed) "alice" "turn.bitecho.org" "secret123"
                                                     server-addr client-addr 600)]
                                           (.send server-ch resp sender))

                                         (= (:msg-type parsed) turn/METHOD_CREATE_PERMISSION_REQUEST)
                                         (let [resp (turn/make-create-permission-success-response
                                                     (:tx-id parsed) "alice" "turn.bitecho.org" "secret123")]
                                           (.send server-ch resp sender))

                                         (= (:msg-type parsed) turn/METHOD_CHANNEL_BIND_REQUEST)
                                         (let [ch (:channel-number parsed)
                                               p (:peer-address parsed)
                                               p-sock (InetSocketAddress. ^String (:ip p) (int (:port p)))
                                               resp (turn/make-channel-bind-success-response
                                                     (:tx-id parsed) "alice" "turn.bitecho.org" "secret123")]
                                           (swap! bound-channels assoc ch p-sock)
                                           (.send server-ch resp sender))

                                         (= (:msg-type parsed) turn/METHOD_REFRESH_REQUEST)
                                         (let [resp (turn/make-refresh-success-response
                                                     (:tx-id parsed) "alice" "turn.bitecho.org" "secret123" 600)]
                                           (.send server-ch resp sender))))))))
                             (Thread/sleep 5)))))]
      (try
        ;; Create node wired to real UDP channel and mock TURN server via :turn-config
        (let [node (api/create-node {:port client-port
                                     :setup "active"
                                     :use-turn-relay? true
                                     :turn-config {:username "alice"
                                                   :password "secret123"
                                                   :server-addr server-addr
                                                   :lifetime 600
                                                   :force-relay? true}})
              conn-state (dc/create-connection
                          (merge (:opts node)
                                 {:cert-data (:cert-data node)
                                  :ice-ufrag "aliceU"
                                  :ice-pwd "alicePwd1234567890123456"
                                  :remote-ice-ufrag "peerU"
                                  :remote-ice-pwd "peerPwd1234567890123456"
                                  :remote-candidates [{:ip "127.0.0.1" :port peer-port}]})
                          true)
              callbacks {:on-turn-event (fn [evt] (swap! turn-events conj evt))}]
          (reset! (:channel node) client-ch)
          (reset! (:state-atom node) conn-state)
          (reset! (:remote-addr node) peer-addr)
          (api/set-callbacks! node callbacks)

          ;; 1. Fire :turn/refresh timeout via api/apply-action! -> sends unauthenticated Allocate to server-addr
          (api/apply-action! node #(dc/handle-timeout % :turn/refresh 1000 nil) callbacks)

          ;; Pump UDP client socket for 401 -> Auth Allocate -> Allocate OK -> auto CreatePermission + ChannelBind -> Bound!
          (let [rx-buf (ByteBuffer/allocate 65536)]
            (loop [step 0]
              (when (and (< step 100)
                         (not= :channel-bound (get-in @(:state-atom node) [:turn-client :state])))
                (.clear rx-buf)
                (when-let [sender (.receive client-ch rx-buf)]
                  (.flip rx-buf)
                  (let [bytes (bb->bytes rx-buf)]
                    (api/apply-action! node #(dc/handle-receive % bytes (+ 1000 (* step 10)) sender) callbacks)))
                (Thread/sleep 10)
                (recur (inc step)))))

          (is (= :channel-bound (get-in @(:state-atom node) [:turn-client :state])))
          (is (some #(= :turn-allocated (:type %)) @turn-events))
          (is (some #(= :turn-permission-created (:type %)) @turn-events))
          (is (some #(= :turn-channel-bound (:type %)) @turn-events))

          ;; 2. Trigger STUN check from client -> automatically wrapped in ChannelData (0x4000) to TURN server -> relayed to peer-ch!
          (api/apply-action! node #(dc/handle-timeout % :stun/keepalive 2000 nil) callbacks)
          (let [peer-buf (ByteBuffer/allocate 65536)]
            (loop [tries 0]
              (when (< tries 50)
                (.clear peer-buf)
                (if-let [_sender (.receive peer-ch peer-buf)]
                  (do
                    (.flip peer-buf)
                    (deliver peer-received (bb->bytes peer-buf)))
                  (do (Thread/sleep 10) (recur (inc tries)))))))

          (let [peer-bytes (deref peer-received 2000 nil)]
            (is (some? peer-bytes))
            (when peer-bytes
              (let [stun-at-peer (stun/handle-packet (ByteBuffer/wrap peer-bytes)
                                                     server-addr
                                                     {:ice-ufrag "peerU" :ice-pwd "peerPwd1234567890123456"})]
                (is (true? (:use-candidate? stun-at-peer)))
                ;; Peer sends STUN Binding Response back to TURN server -> server wraps in ChannelData 0x4000 -> client receives & nominates!
                (.send peer-ch (:response stun-at-peer) server-addr))))

          (let [rx-buf (ByteBuffer/allocate 65536)]
            (loop [tries 0]
              (when (and (< tries 50) (not (:nominated? @(:state-atom node))))
                (.clear rx-buf)
                (when-let [sender (.receive client-ch rx-buf)]
                  (.flip rx-buf)
                  (let [bytes (bb->bytes rx-buf)]
                    (api/apply-action! node #(dc/handle-receive % bytes 2500 sender) callbacks)
                    (deliver client-received true)))
                (Thread/sleep 10)
                (recur (inc tries)))))

          (is (true? (deref client-received 2000 false)))
          (is (= :connected (:ice-connection-state @(:state-atom node))))
          (is (true? (:nominated? @(:state-atom node))))
          (is (some #(= (first %) :channel-data-from-client) @server-log))
          (is (some #(= (first %) :UDP-from-peer->channel-data) @server-log))

          ;; 3. Advance past refresh-at-ms (481000ms) and verify live Refresh round-trip over UDP
          (api/apply-action! node #(dc/handle-timeout % :turn/refresh 482000 nil) callbacks)
          (let [rx-buf (ByteBuffer/allocate 65536)]
            (loop [tries 0]
              (when (and (< tries 50) (not (some #(= :turn-refreshed (:type %)) @turn-events)))
                (.clear rx-buf)
                (when-let [sender (.receive client-ch rx-buf)]
                  (.flip rx-buf)
                  (let [bytes (bb->bytes rx-buf)]
                    (api/apply-action! node #(dc/handle-receive % bytes 482100 sender) callbacks)))
                (Thread/sleep 10)
                (recur (inc tries)))))
          (is (some #(= :turn-refreshed (:type %)) @turn-events))

          ;; 4. Verify api/start! automatic TURN allocation kickoff
          (let [start-events (atom [])
                start-node (api/create-node {:port 0
                                             :setup "passive"
                                             :turn-config {:username "alice"
                                                           :password "secret123"
                                                           :server-addr server-addr
                                                           :lifetime 600}})]
            (try
              (api/start! start-node
                          {:ip "127.0.0.1"
                           :port peer-port
                           :remote-ice-ufrag "peerU"
                           :remote-ice-pwd "peerPwd1234567890123456"}
                          {:on-turn-event #(swap! start-events conj %)})
              (loop [w 0]
                (when (and (< w 100)
                           (not (some #(= :turn-allocated (:type %)) @start-events)))
                  (Thread/sleep 10)
                  (recur (inc w))))
              (is (some #(= :turn-allocated (:type %)) @start-events))
              (finally
                (api/close! start-node)))))
        (finally
          (reset! running? false)
          (future-cancel server-fut)
          (.close server-ch)
          (.close client-ch)
          (.close peer-ch))))))
