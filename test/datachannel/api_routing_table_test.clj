(ns datachannel.api-routing-table-test
  (:require [clojure.test :refer [deftest is testing]]
            [datachannel.api :as api]))

(deftest test-routing-table-ttl-reaper
  (testing "The routing table background reaper drops stale, closed, disconnected, and idle peers"
    (let [opts {:port 5005}
          listener-node (api/listen! opts {})
          routing-table (:routing-table listener-node)
          now (System/currentTimeMillis)]
      (try
        ;; 1. Unverified stale connection (>30s)
        (swap! routing-table assoc "mock-unverified"
               {:state-atom (atom {:state :connected
                                   :ice-connection-state :new
                                   :last-stun-received (- now 31000)})})
        ;; 2. Closed connection even if ice-connection-state is :connected
        (swap! routing-table assoc "mock-closed"
               {:state-atom (atom {:state :closed
                                   :ice-connection-state :connected
                                   :last-stun-received now})})
        ;; 3. Disconnected / failed connection
        (swap! routing-table assoc "mock-disconnected"
               {:state-atom (atom {:state :connected
                                   :ice-connection-state :disconnected
                                   :last-stun-received now})})
        (swap! routing-table assoc "mock-failed"
               {:state-atom (atom {:state :connected
                                   :ice-connection-state :failed
                                   :last-stun-received now})})
        ;; 4. Idle connection (>60s) even if :ice-connection-state is :connected
        (swap! routing-table assoc "mock-idle-60s"
               {:state-atom (atom {:state :connected
                                   :ice-connection-state :connected
                                   :last-stun-received (- now 61000)})})
        ;; 5. Healthy active connection (should NOT be reaped)
        (swap! routing-table assoc "mock-healthy"
               {:state-atom (atom {:state :connected
                                   :ice-connection-state :connected
                                   :last-stun-received now})})

        ;; Wait a little over 10 seconds for the background reaper to run its 10s cycle
        (Thread/sleep 11000)

        (is (= #{"mock-healthy"} (set (keys @routing-table)))
            "Only the healthy active connection should remain in the routing table")
        (finally
          (api/close! listener-node))))))

(deftest test-reap-expired-children-clj-closes-non-shared-channel-and-clears-refs
  (testing "BIP-028 Phase 3: JVM reap-expired-children! closes non-shared Closeable channel, preserves shared channel, and clears deframer/callbacks"
    (let [now (System/currentTimeMillis)
          non-shared-closed? (atom false)
          shared-closed? (atom false)
          non-shared-ch (reify java.io.Closeable
                          (close [_] (reset! non-shared-closed? true)))
          shared-ch (reify java.io.Closeable
                      (close [_] (reset! shared-closed? true)))
          ns-deframer (atom {:buf (byte-array 16)})
          ns-callbacks (atom {:on-close (fn [] nil)})
          ns-channel-atom (atom non-shared-ch)
          sh-deframer (atom {:buf (byte-array 16)})
          sh-callbacks (atom {:on-close (fn [] nil)})
          sh-channel-atom (atom shared-ch)
          rt (atom {"dead-non-shared"
                    {:running (atom true)
                     :shared-channel? false
                     :channel ns-channel-atom
                     :selector (atom nil)
                     :deframer-atom ns-deframer
                     :callbacks ns-callbacks
                     :state-atom (atom {:state :closed :last-any-traffic (- now 70000)})}
                    "dead-shared"
                    {:running (atom true)
                     :shared-channel? true
                     :channel sh-channel-atom
                     :selector (atom nil)
                     :deframer-atom sh-deframer
                     :callbacks sh-callbacks
                     :state-atom (atom {:state :closed :last-any-traffic (- now 70000)})}})]
      (api/reap-expired-children! rt now)
      (is (empty? @rt))
      (is (true? @non-shared-closed?)
          "Non-shared Closeable channel must be closed on JVM reap")
      (is (nil? @ns-channel-atom)
          "Non-shared channel atom must be cleared to nil")
      (is (false? @shared-closed?)
          "Shared listener channel must NOT be closed when reaping a child")
      (is (nil? @ns-deframer)
          "Non-shared child deframer-atom must be cleared on JVM reap")
      (is (= {} @ns-callbacks)
          "Non-shared child callbacks atom must be cleared on JVM reap")
      (is (nil? @sh-deframer)
          "Shared child deframer-atom must be cleared on JVM reap")
      (is (= {} @sh-callbacks)
          "Shared child callbacks atom must be cleared on JVM reap"))))
