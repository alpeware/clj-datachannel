(ns datachannel.cljs-runner
  "Compiles and runs ClojureScript test runner on Node.js for clj-datachannel,
   plus a real cross-runtime JVM <-> Node.js RFC 9147 DTLS 1.3 + X25519MLKEM768 wire interop test."
  (:require [cljs.build.api :as cljs]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [datachannel.buffer :as b]
            [datachannel.dtls :as dtls]
            [datachannel.dtls13 :as dtls13])
  (:gen-class))

(defn- hex->bytes
  [^String s]
  (let [n (quot (count s) 2)
        out (byte-array n)]
    (dotimes [i n]
      (aset-byte out i (unchecked-byte (Integer/parseInt (subs s (* 2 i) (+ (* 2 i) 2)) 16))))
    out))

(defn- read-node-response!
  [^java.io.BufferedReader rdr]
  (loop [pkts []]
    (let [line (.readLine rdr)]
      (when-not line
        (throw (ex-info "Unexpected EOF from Node.js DTLS 1.3 interop peer" {})))
      (cond
        (str/starts-with? line "PKT ")
        (recur (conj pkts (hex->bytes (subs line 4))))

        (str/starts-with? line "STATE ")
        (let [[_ fin ver grp pfp] (str/split line #" " 5)]
          {:packets pkts
           :finished? (= "true" fin)
           :version ver
           :group grp
           :peer-fp pfp})

        :else
        (recur pkts)))))

(defn- run-interop-direction!
  ([node-bin jvm-client?]
   (run-interop-direction! node-bin "target/cljs-test/test.js" jvm-client?))
  ([node-bin js-bundle-path jvm-client?]
   (let [node-mode (if jvm-client? "server" "client")
         pb (doto (ProcessBuilder. [node-bin js-bundle-path])
              (.redirectErrorStream false))
         _ (.put (.environment pb) "DTLS13_INTEROP_MODE" node-mode)
         proc (.start pb)
         rdr (io/reader (.getInputStream proc))
         wtr (io/writer (.getOutputStream proc))]
     (try
       (let [fp-line (.readLine rdr)
             _ (when-not (and fp-line (str/starts-with? fp-line "FP "))
                 (throw (ex-info "Expected FP line from Node.js peer" {:line fp-line})))
             node-fp (subs fp-line 3)
             jvm-cert (dtls/generate-cert)
             jvm-ctx (dtls/create-ssl-context (:cert jvm-cert) (:key jvm-cert))
             jvm-eng (dtls/create-engine jvm-ctx jvm-client? {:dtls-version :dtls-1.3})
             _ (dtls/begin-handshake! jvm-eng)
             init-pkts (if jvm-client?
                         (:packets (dtls/handshake-step jvm-eng b/empty-bytes))
                         (:packets (read-node-response! rdr)))
             send-to-node-all! (fn [pkts]
                                 (reduce (fn [acc p]
                                           (.write wtr (str "IN " (b/bytes->hex p) "\n"))
                                           (.flush wtr)
                                           (let [r (read-node-response! rdr)]
                                             (-> r
                                                 (update :packets #(into (:packets acc) %)))))
                                         {:packets [] :finished? false}
                                         pkts))
             final-node
             (loop [rounds 0
                    j->n (if jvm-client? init-pkts [])
                    n->j (if jvm-client? [] init-pkts)
                    last-node {:finished? false}]
               (cond
                 (and (dtls/handshake-finished? jvm-eng) (:finished? last-node))
                 last-node

                 (>= rounds 24)
                 (throw (ex-info "Cross-runtime JVM <-> Node.js handshake stalled"
                                 {:jvm-client? jvm-client?
                                  :jvm-finished? (dtls/handshake-finished? jvm-eng)
                                  :node last-node}))

                 (seq j->n)
                 (let [nr (send-to-node-all! j->n)]
                   (recur (inc rounds) [] (:packets nr) nr))

                 (seq n->j)
                 (let [out-pkts (reduce (fn [acc p]
                                          (into acc (:packets (dtls/handshake-step jvm-eng p))))
                                        []
                                        n->j)]
                   (recur (inc rounds) out-pkts [] last-node))

                 :else
                 (throw (ex-info "Cross-runtime JVM <-> Node.js handshake ended prematurely"
                                 {:jvm-client? jvm-client?
                                  :jvm-finished? (dtls/handshake-finished? jvm-eng)
                                  :node last-node}))))
             expected-group (if (dtls13/default-kem-provider) "X25519MLKEM768" "x25519")
            ;; Bidirectional epoch-3 app-data check
             j->n-plain (b/utf8->bytes (str "jvm->node-pqc-" node-mode))
             j->n-wrapped (dtls/wrap-app-data jvm-eng j->n-plain)
             _ (when-not (= :ok (:status j->n-wrapped))
                 (throw (ex-info "JVM wrap-app-data failed" j->n-wrapped)))
             _ (do (.write wtr (str "UNWRAP " (b/bytes->hex (:bytes j->n-wrapped)) "\n"))
                   (.flush wtr))
             n-unwrap-line (.readLine rdr)
             n->j-plain (b/utf8->bytes (str "node->jvm-pqc-" node-mode))
             _ (do (.write wtr (str "WRAP " (b/bytes->hex n->j-plain) "\n"))
                   (.flush wtr))
             n-wrap-line (.readLine rdr)
             j-unwrapped (dtls/unwrap-packet jvm-eng (hex->bytes (subs n-wrap-line 8)))]
         (when-not (and (= "1.3" (dtls/negotiated-version jvm-eng))
                        (= "1.3" (:version final-node))
                        (= expected-group (dtls/negotiated-group jvm-eng))
                        (= expected-group (:group final-node))
                        (dtls/verify-peer-fingerprint jvm-eng node-fp)
                        (= (:fingerprint jvm-cert) (:peer-fp final-node))
                        (= (str "UNWRAPPED " (b/bytes->hex j->n-plain)) n-unwrap-line)
                        (= :ok (:status j-unwrapped))
                        (= (b/bytes->hex n->j-plain) (b/bytes->hex (:bytes j-unwrapped))))
           (throw (ex-info "Cross-runtime JVM <-> Node.js DTLS 1.3 interop assertion failed"
                           {:jvm-client? jvm-client?
                            :jvm-ver (dtls/negotiated-version jvm-eng)
                            :jvm-grp (dtls/negotiated-group jvm-eng)
                            :node final-node
                            :n-unwrap-line n-unwrap-line
                            :j-unwrapped (:status j-unwrapped)})))
         (println (str "PASS cross-runtime "
                       (if jvm-client? "JVM(RSA-PSS 0x0804)->Node(ECDSA 0x0403)" "Node(ECDSA 0x0403)->JVM(RSA-PSS 0x0804)")
                       " DTLS " (:version final-node) " group=" (:group final-node) " mutual-FP+app-data OK"))
         (.write wtr "QUIT\n")
         (.flush wtr)
         (.waitFor proc))
       (finally
         (.destroyForcibly proc))))))

(defn -main
  "Builds ClojureScript tests and executes Node test runner + JVM<->Node DTLS 1.3 wire interop
   (under BOTH :none and Closure :advanced optimization with ZERO external app externs)."
  [& _args]
  (println "\n=== Compiling clj-datachannel ClojureScript tests for Node.js ===")
  (try
    (cljs/build (cljs/inputs "src" "test")
                {:main 'datachannel.cljs-test-runner
                 :output-to "target/cljs-test/test.js"
                 :target :nodejs
                 :output-dir "target/cljs-test/out"
                 :optimizations :none})
    (println "=== Running Node.js test runner ===")
    (let [node-bin (or (System/getenv "NODE_BIN")
                       (let [local-node (java.io.File. (System/getProperty "user.home") ".local/bin/node")]
                         (if (.canExecute local-node)
                           (.getAbsolutePath local-node)
                           "node")))
          proc (-> (ProcessBuilder. [node-bin "target/cljs-test/test.js"])
                   (.inheritIO)
                   (.start))
          exit-code (.waitFor proc)]
      (when-not (zero? exit-code)
        (System/exit exit-code))
      (println "\n=== Running Live Cross-Runtime JVM <-> Node.js DTLS 1.3 + X25519MLKEM768 Wire Interop (:none) ===")
      (run-interop-direction! node-bin "target/cljs-test/test.js" true)
      (run-interop-direction! node-bin "target/cljs-test/test.js" false)
      (println "\n=== Compiling :advanced Bundle (ZERO external app externs) + Live JVM <-> Node.js Interop ===")
      (cljs/build (cljs/inputs "src" "test")
                  {:main 'datachannel.cljs-test-runner
                   :output-to "target/cljs-adv/test-adv.js"
                   :target :nodejs
                   :output-dir "target/cljs-adv/out"
                   :optimizations :advanced})
      (run-interop-direction! node-bin "target/cljs-adv/test-adv.js" true)
      (run-interop-direction! node-bin "target/cljs-adv/test-adv.js" false)
      (System/exit 0))
    (catch Throwable t
      (.printStackTrace t)
      (System/exit 1))))
