(ns org.replikativ.geheimnis.kem-test
  (:require #?(:clj [clojure.test :refer [deftest is]]
               :cljs [cljs.test :refer-macros [deftest is async]])
            [clojure.core.async :as a]
            [org.replikativ.geheimnis.codec :as codec]
            [org.replikativ.geheimnis.kem :as kem]))

;; Disposable JVM key, encapsulated by Node Web Crypto after importing its SPKI.
;; Both providers must recover the same secret from the PKCS#8 key and ciphertext.
(def ^:private interop-private "MFQCAQAwCwYJYIZIAWUDBAQCBEKAQKEZs7l14jrumudqo1ha7lIvrB6JQ9XGGI3bCiyG5JKwHCsirfqBrkKoitmPnNKaKrE49S9-Qg-2C6NDGmvkc5c")
(def ^:private interop-ciphertext
  (str "n_bWmOPDDZwdXegODWPHHAffW5ACkiTcwkzj5ZCL0H0h2P-3Co7k6PwhaURpxdrEouChlQrt2biF-SRuP-VHJJKLjUZummtI"
       "toP6vFgwd81JGsqn5jdoh9aiTkMUgAqbZsN83W3Yej-Y0lIliIheB70ibXG8_PB0uioqGnhreUtbvFRBlPHHqfzONOB1scvi"
       "nyzC3Xo37cFrw71JgIZ06pIYOGs91Y3SVoTGvR0LcyyYYyLzx_-m5cOEEBSVsO1_fTfR9k_vxYj_ZsgVb7ETHS9D_SoqmG4p"
       "VE00Bd9guyxgYEJ4lujKmlb_mETcJyQeJErH999Db_uMrhFpZOrhut1hCIp9_8GvTljReOVGAkErQA3_otsZM5WCcLfZEWb-"
       "4eSVyN1fICZx1yBIaVpvh33mHBnU-taqgFDXUwuMu3NooeJ_1IYDjlt26CcGLB96snVoJFpessb9DVpbD0gG4z8RowkJJ-1m"
       "1vUYIqX053ts_mtBTyYQv11EpvU6cMe6fI_9-FtYNbhnSStNHoRxlHpcCuOVzjPuaIy3rQYa3FClfZ_x8w9RsDW-5UcVqsvQ"
       "14f93ZV5hvt-RjNiR82IHJMVT24KPGRiVsC4F3RzpTQ9DYZ3MNRe3WrTq5IKrb7Q2OdiDPaHJjR0m5TA87eTCh0sPcu4nnVE"
       "Hl6uMdeothmJ2pzdFAV5Yrx3R2xrim59akGTr8Raq2lgn0jWr5KYyb1mojmrulwAiZG1TaRTLRTKz6veU6Jk5Nd_6GFMt4nM"
       "0s-qoBcqhbqKscDdD0X1wsYKWQF54EthbwYWXZahxC6M4R1TLs_u6nr-hbM6ZRzzXf_1g8Pqs5GlcQs-pySe---ubrJwzUBh"
       "Y5p_-EqgRcHlJ4Z1AW5rHaAap3X1V3BdCzntMGVHkInQf9yI3G7fVwIf1rPIfvveHUVf3zT9RLfL1lMnTRzrWRWSy7LCFnQu"
       "IH_70POea01MkLAqVfd8BIdyuOWxFsvapUBpdkxUVDKOszaete9yTckjhWsqYB_eDAqQXDRJwp4pE7KP-uCIp_vYyhruYePI"
       "b8D0PcBM_2_TwqELE6h9IgmBikOLphWj2XbqV0DwxTLgzS51CTOmunfK_TXSXakuSgkuvASZkWDQUpY_O-YriBGJtQNWVNxM"
       "Z_cGSQx8Lh2TLgNQ7XESHuUcL0eexvl9yxPbQkMTPKhAlO_zyzA57P-Jbhvpy1HLfXHe_XfqPqh8pB3QlPLxuCsRCbSnbN1s"
       "BhsWXJJjaJltKLOHzNuc7CfbxSphCfRn0zmcwNCvoa4zbliQPQUCYF6y1QuWGuPWa1__JpwMo5wXW5PrpmOGcPOnUDsYIyr-"
       "ovKnxTthMEX93txY-70HVbn4OGG3qsCcIfA4ilo7VxvRCbUm4Ly0btoT1iYYK0329BWFkvTsPcCWyEfw788T9shMv5Cjhuu3"
       "xWg-p1UGLbk"))
(def ^:private interop-secret "PHwlcbU63AinH2o3BTFSFdUSn0sJzzs3fMRtUDok4Xk")

(defn- error? [value]
  (instance? #?(:clj Exception :cljs js/Error) value))

(defn require-ml-kem? []
  (= "1" #?(:clj (System/getenv "GEHEIMNIS_REQUIRE_ML_KEM")
            :cljs (when (exists? js/process)
                    (aget (.-env js/process) "GEHEIMNIS_REQUIRE_ML_KEM")))))

(defn- check-kem []
  (a/go
    (let [pair (a/<! (kem/generate-keypair))]
      (if (or (require-ml-kem?) (not= ::kem/unsupported (:type (ex-data pair))))
        (do
          (is (map? pair) "key generation succeeds")
          (when (map? pair)
            (is (= 1184 (codec/blen (:public pair)))))
          (let [result (a/<! (kem/encapsulate (:public pair)))
                {:keys [ciphertext shared-secret]} result]
            (is (map? result) "encapsulation succeeds")
            (when (map? result)
              (is (= 1088 (codec/blen ciphertext)))
              (is (= 32 (codec/blen shared-secret)))
              (let [recovered (a/<! (kem/decapsulate (:private pair) ciphertext))]
                (is (= (codec/bytes->hex shared-secret)
                       (when-not (error? recovered) (codec/bytes->hex recovered)))))
              (let [tampered (codec/sub-bytes ciphertext (codec/blen ciphertext))]
                #?(:clj (aset-byte ^bytes tampered 0 (unchecked-byte (bit-xor 1 (aget ^bytes tampered 0))))
                   :cljs (aset tampered 0 (bit-xor 1 (aget tampered 0))))
                (let [recovered (a/<! (kem/decapsulate (:private pair) tampered))]
                  (is (not (error? recovered)))
                  (when-not (error? recovered)
                    (is (= 32 (codec/blen recovered)))
                    (is (not= (codec/bytes->hex shared-secret) (codec/bytes->hex recovered))))))))
          (let [recovered (a/<! (kem/decapsulate
                                 (codec/b64url->bytes interop-private)
                                 (codec/b64url->bytes interop-ciphertext)))]
            (is (= interop-secret
                   (when-not (error? recovered) (codec/bytes->b64url recovered))))))
        (is (= ::kem/unsupported (:type (ex-data pair)))))
      (is (error? (a/<! (kem/encapsulate (codec/zeros 32)))))
      (is (error? (a/<! (kem/decapsulate (:private pair) (codec/zeros 1087))))))))

(deftest ml-kem-768
  #?(:clj (a/<!! (check-kem))
     :cljs (async done (a/take! (check-kem) (fn [_] (done))))))
