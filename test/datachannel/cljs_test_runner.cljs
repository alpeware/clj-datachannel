(ns datachannel.cljs-test-runner
  "Node.js ClojureScript test runner for clj-datachannel portable Sans-IO namespaces."
  (:require [cljs.test :as test :refer-macros [run-tests]]
            [clojure.string :as str]
            [datachannel.buffer :as b]
            [datachannel.cljc-sans-io-test]
            [datachannel.dtls :as dtls]
            [datachannel.dtls13-engine-test]
            [datachannel.dtls13-test]
            [goog.object :as gobj]))

(def ^{:doc "Atom holding aggregate test run summary."} summary-atom
  (atom {:fail 0 :error 0 :pass 0 :test 0}))

(defmethod test/report [::test/default :summary] [m]
  (reset! summary-atom m)
  (println "\nRan" (:test m) "tests containing"
           (+ (:pass m) (:fail m) (:error m)) "assertions.")
  (println (:fail m) "failures," (:error m) "errors."))

(defmethod test/report [::test/default :end-run-tests] [_m]
  (let [{:keys [fail error]} @summary-atom]
    (if (and (zero? fail) (zero? error))
      (.exit js/process 0)
      (.exit js/process 1))))

(defn- hex->bytes
  [s]
  (let [n (quot (count s) 2)
        out (js/Uint8Array. n)]
    (dotimes [i n]
      (aset out i (js/parseInt (subs s (* 2 i) (+ (* 2 i) 2)) 16)))
    out))

(defn- run-interop-peer!
  [mode]
  (let [readline (js/require "readline")
        client? (= mode "client")
        cert (dtls/generate-cert)
        ctx (dtls/create-ssl-context (:cert cert) (:key cert))
        eng (dtls/create-engine ctx client? {:dtls-version :dtls-1.3})
        rl (js-invoke readline "createInterface"
                      #js {"input" (gobj/get js/process "stdin")
                           "terminal" false})]
    (dtls/begin-handshake! eng)
    (println "FP" (:fingerprint cert))
    (when client?
      (let [r (dtls/handshake-step eng b/empty-bytes)]
        (doseq [p (:packets r)]
          (println "PKT" (b/bytes->hex p)))
        (println "STATE" (boolean (dtls/handshake-finished? eng))
                 (or (dtls/negotiated-version eng) "nil")
                 (or (dtls/negotiated-group eng) "nil")
                 (or (dtls/peer-fingerprint eng) "nil"))))
    (js-invoke rl "on" "line"
               (fn [line]
                 (let [trimmed (str/trim (str line))]
                   (cond
                     (= trimmed "QUIT")
                     (do (js-invoke rl "close") (js-invoke js/process "exit" 0))

                     (str/starts-with? trimmed "IN ")
                     (let [in-bytes (hex->bytes (subs trimmed 3))
                           r (dtls/handshake-step eng in-bytes)]
                       (doseq [p (:packets r)]
                         (println "PKT" (b/bytes->hex p)))
                       (println "STATE" (boolean (dtls/handshake-finished? eng))
                                (or (dtls/negotiated-version eng) "nil")
                                (or (dtls/negotiated-group eng) "nil")
                                (or (dtls/peer-fingerprint eng) "nil")))

                     (str/starts-with? trimmed "WRAP ")
                     (let [plain (hex->bytes (subs trimmed 5))
                           w (dtls/wrap-app-data eng plain)]
                       (println "WRAPPED" (if (= :ok (:status w)) (b/bytes->hex (:bytes w)) "ERR")))

                     (str/starts-with? trimmed "UNWRAP ")
                     (let [net (hex->bytes (subs trimmed 7))
                           u (dtls/unwrap-packet eng net)]
                       (println "UNWRAPPED" (if (= :ok (:status u)) (b/bytes->hex (:bytes u)) "ERR")))))))))

(defn -main
  "Main entry point for Node.js ClojureScript test runner."
  [& _args]
  (if-let [mode (gobj/get (gobj/get js/process "env") "DTLS13_INTEROP_MODE")]
    (run-interop-peer! mode)
    (do
      (println "Running clj-datachannel ClojureScript tests on Node.js...")
      (run-tests 'datachannel.cljc-sans-io-test
                 'datachannel.dtls13-engine-test
                 'datachannel.dtls13-test))))

(set! *main-cli-fn* -main)
