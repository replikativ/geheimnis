(ns org.replikativ.geheimnis.composite-sign-test
  (:require [clojure.test :refer [deftest is]]
            [org.replikativ.geheimnis.codec :as codec]
            [org.replikativ.geheimnis.composite-sign :as composite]))

(deftest both-components-must-verify
  (let [{:keys [private public]} (composite/generate-keypair-sync)
        message (codec/str->bytes "vote")
        signature (composite/sign-sync private message)]
    (is (= composite/signature-size (alength ^bytes signature)))
    (is (true? (composite/verify-sync public message signature)))
    (is (false? (composite/verify-sync public (codec/str->bytes "different vote") signature)))
    (doseq [offset [0 3309]]
      (let [damaged (aclone ^bytes signature)]
        (aset-byte damaged offset (unchecked-byte (bit-xor 1 (aget damaged offset))))
        (is (false? (composite/verify-sync public message damaged)))))
    (is (false? (composite/verify-sync public message (byte-array 64))))
    (is (false? (composite/verify-sync (byte-array 32) message signature)))
    (is (false? (composite/verify-sync (byte-array composite/public-key-size) message signature)))))
