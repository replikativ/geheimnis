(ns org.replikativ.geheimnis.kem
  "FIPS 203 ML-KEM-768 key encapsulation via JCA or Web Crypto."
  (:require [clojure.core.async :as a]
            [org.replikativ.geheimnis.codec :as codec]
            [org.replikativ.geheimnis.core :as core])
  #?(:clj (:import [java.security KeyFactory KeyPairGenerator NoSuchAlgorithmException]
                   [java.security.spec PKCS8EncodedKeySpec X509EncodedKeySpec]
                   [javax.crypto SecretKey])))

(def ^:private algorithm "ML-KEM-768")
(def public-key-size 1184)
(def ciphertext-size 1088)

;; RFC 9935 SubjectPublicKeyInfo for id-alg-ml-kem-768, with absent parameters.
(def ^:private spki-prefix (codec/hex->bytes "308204b2300b0609608648016503040402038204a100"))

(defn- checked-bytes [field value size]
  (when-not (and #?(:clj (bytes? value) :cljs (instance? js/Uint8Array value))
                 (= size (codec/blen value)))
    (throw (ex-info "Invalid ML-KEM-768 byte encoding"
                    {:field field :expected-bytes size})))
  value)

(defn- spki->public-key [spki]
  (let [offset (codec/blen spki-prefix)
        size (+ offset public-key-size)]
    (checked-bytes :spki spki size)
    (when-not (core/ct-equal? spki-prefix (codec/sub-bytes spki offset))
      (throw (ex-info "Unexpected ML-KEM-768 SPKI prefix" {:field :spki})))
    #?(:clj (java.util.Arrays/copyOfRange ^bytes spki offset size)
       :cljs (.slice spki offset))))

#?(:clj
   (defn- new-kem []
     ;; Resolve lazily so loading this namespace also works on older JDKs.
     (clojure.lang.Reflector/invokeStaticMethod
      (Class/forName "javax.crypto.KEM") "getInstance" (object-array [algorithm]))))

(defn- unsupported [cause]
  (ex-info "ML-KEM-768 is unavailable on this runtime"
           {:type ::unsupported :algorithm algorithm}
           cause))

#?(:cljs
   (defn- subtle []
     (let [crypto (some-> js/globalThis .-crypto .-subtle)]
       (if (and crypto
                (fn? (aget crypto "encapsulateBits"))
                (fn? (aget crypto "decapsulateBits")))
         crypto
         (throw (unsupported nil))))))

(defn- result-channel [f]
  (let [ch (a/promise-chan)
        deliver (fn [value] (a/put! ch value) (a/close! ch))]
    #?(:clj (try
              (deliver (f))
              (catch NoSuchAlgorithmException e (deliver (unsupported e)))
              (catch ClassNotFoundException e (deliver (unsupported e)))
              (catch Exception e (deliver e)))
       :cljs (-> (js/Promise.resolve)
                 (.then f)
                 (.then deliver
                        (fn [cause]
                          (deliver (cond
                                     (ex-data cause) cause
                                     (= "NotSupportedError" (.-name cause)) (unsupported cause)
                                     :else (ex-info "ML-KEM-768 operation failed"
                                                    {:algorithm algorithm} cause)))))))
    ch))

(defn generate-keypair
  "Generate a fresh ML-KEM-768 keypair. Returns a channel of
   {:public <1184-byte FIPS 203 key> :private <DER PKCS#8 bytes>} or an
   exception.
   The private key encoding contains secret material."
  []
  (result-channel
   (fn []
     #?(:clj
        (let [pair (.generateKeyPair (KeyPairGenerator/getInstance algorithm))]
          {:public (spki->public-key (.getEncoded (.getPublic pair)))
           :private (.getEncoded (.getPrivate pair))})
        :cljs
        (let [crypto (subtle)]
          (-> (.generateKey crypto #js {:name algorithm} true
                            #js ["encapsulateBits" "decapsulateBits"])
              (.then (fn [pair]
                       (js/Promise.all
                        #js [(.exportKey crypto "spki" (.-publicKey pair))
                             (.exportKey crypto "pkcs8" (.-privateKey pair))])))
              (.then (fn [keys]
                       {:public (spki->public-key (js/Uint8Array. (aget keys 0)))
                        :private (js/Uint8Array. (aget keys 1))}))))))))

(defn encapsulate
  "Encapsulate to a raw 1184-byte ML-KEM-768 public key. Returns a channel of
   {:ciphertext <1088 bytes> :shared-secret <32 bytes>} or an exception.
   Send only the ciphertext. Derive application keys using the protocol's KDF."
  [public-key]
  (result-channel
   (fn []
     (let [spki (codec/concat-bytes
                 [spki-prefix (checked-bytes :public-key public-key public-key-size)])]
       #?(:clj
          (let [factory (KeyFactory/getInstance algorithm)
                public (.generatePublic factory (X509EncodedKeySpec. spki))
                result (.encapsulate (.newEncapsulator (new-kem) public))]
            {:ciphertext (.encapsulation result)
             :shared-secret (.getEncoded ^SecretKey (.key result))})
          :cljs
          (let [crypto (subtle)
                params #js {:name algorithm}]
            (-> (.importKey crypto "spki" spki params false #js ["encapsulateBits"])
                (.then #(js-invoke crypto "encapsulateBits" params %))
                (.then (fn [result]
                         {:ciphertext (js/Uint8Array. (aget result "ciphertext"))
                          :shared-secret (js/Uint8Array. (aget result "sharedKey"))})))))))))

(defn decapsulate
  "Recover the 32-byte shared secret from a DER PKCS#8 private key and a
   1088-byte ciphertext. Returns a channel of bytes or an exception.
   A well-sized invalid ciphertext can yield an unrelated secret without an
   error (ML-KEM implicit rejection). The surrounding protocol must authenticate
   the exchange before treating it as successful."
  [private-key ciphertext]
  (result-channel
   (fn []
     (checked-bytes :ciphertext ciphertext ciphertext-size)
     #?(:clj
        (let [factory (KeyFactory/getInstance algorithm)
              private (.generatePrivate factory (PKCS8EncodedKeySpec. private-key))
              secret (.decapsulate (.newDecapsulator (new-kem) private) ciphertext)]
          (.getEncoded ^SecretKey secret))
        :cljs
        (let [crypto (subtle)
              params #js {:name algorithm}]
          (-> (.importKey crypto "pkcs8" private-key params false #js ["decapsulateBits"])
              (.then #(js-invoke crypto "decapsulateBits" params % ciphertext))
              (.then #(js/Uint8Array. %))))))))
