(ns org.replikativ.geheimnis.composite-sign
  "RFC 10073 ML-DSA-65 + Ed25519 with an empty application context.
  Raw keys and signatures contain the ML-DSA component first. The portable
  operations return channels, with exceptions delivered as values."
  (:require [clojure.core.async :as a]
            [org.replikativ.geheimnis.codec :as codec]
            [org.replikativ.geheimnis.sign :as ed]
            [org.replikativ.geheimnis.core :as core]
            #?(:cljs [goog.object :as gobj]))
  #?(:clj (:import [java.security MessageDigest SecureRandom]
                   [org.bouncycastle.crypto.params Ed25519PrivateKeyParameters
                    Ed25519PublicKeyParameters ParametersWithContext ParametersWithRandom]
                   [org.bouncycastle.crypto.signers Ed25519Signer]
                   [org.bouncycastle.pqc.crypto.mldsa MLDSAParameters
                    MLDSAPrivateKeyParameters MLDSAPublicKeyParameters MLDSASigner])))

(def private-key-size 64)
(def public-key-size 1984)
(def signature-size 3373)

(def ^:private label (codec/str->bytes "COMPSIG-MLDSA65-Ed25519-SHA512"))
(def ^:private frame
  (codec/concat-bytes [(codec/str->bytes "CompositeAlgorithmSignatures2025") label
                       (codec/hex->bytes "00")]))

(defn- slice [value start end]
  #?(:clj (java.util.Arrays/copyOfRange ^bytes value (int start) (int end))
     :cljs (.slice value start end)))

(defn- sized-bytes? [value size]
  (and #?(:clj (bytes? value) :cljs (instance? js/Uint8Array value))
       (= size (codec/blen value))))

(defn- require-size [value size]
  (when-not (sized-bytes? value size)
    (throw (ex-info "Invalid composite key length" {:expected size}))))

#?(:clj
   (do
     (defonce ^:private rng (delay (SecureRandom.)))

     (defn- ml-private [seed]
       (MLDSAPrivateKeyParameters. MLDSAParameters/ml_dsa_65 seed))

     (defn- framed-message [message]
       (codec/concat-bytes [frame (.digest (MessageDigest/getInstance "SHA-512") ^bytes message)]))

     (defn- init-ml [signing? key]
       (doto (MLDSASigner.)
         (.init signing? (ParametersWithContext.
                          (if signing? (ParametersWithRandom. key @rng) key)
                          label))))

     (defn generate-keypair-sync []
       (let [ml-seed (core/random-bytes 32)
             ml (ml-private ml-seed)
             ed (Ed25519PrivateKeyParameters. ^bytes (core/random-bytes 32))]
         {:public (codec/concat-bytes [(.getEncoded (.getPublicKeyParameters ml))
                                       (.getEncoded (.generatePublicKey ed))])
          :private (codec/concat-bytes [ml-seed (.getEncoded ed)])}))

     (defn sign-sync [private-key message]
       (require-size private-key private-key-size)
       (let [data (framed-message message)
             ml (init-ml true (ml-private (slice private-key 0 32)))
             ed (doto (Ed25519Signer.)
                  (.init true (Ed25519PrivateKeyParameters. ^bytes private-key 32)))]
         (.update ml data 0 (alength ^bytes data))
         (.update ed data 0 (alength ^bytes data))
         (codec/concat-bytes [(.generateSignature ml) (.generateSignature ed)])))

     (defn- ed-public-key [public-key]
       (try
         (Ed25519PublicKeyParameters. ^bytes public-key 1952)
         (catch IllegalArgumentException _ nil)))

     (defn verify-sync [public-key message signature]
       (and (sized-bytes? public-key public-key-size)
            (sized-bytes? signature signature-size)
            (if-let [key (ed-public-key public-key)]
              (let [data (framed-message message)
                    ed (doto (Ed25519Signer.) (.init false key))]
                (.update ed data 0 (alength ^bytes data))
                (and (.verifySignature ed (slice signature 3309 signature-size))
                     (let [ml (init-ml false (MLDSAPublicKeyParameters.
                                              MLDSAParameters/ml_dsa_65
                                              (slice public-key 0 1952)))]
                       (.update ml data 0 (alength ^bytes data))
                       (.verifySignature ml (slice signature 0 3309)))))
              false)))

     (defn- result-channel [f]
       (let [channel (a/chan 1)]
         (a/put! channel (try (f) (catch Exception error error)))
         (a/close! channel)
         channel))))

#?(:cljs
   (do
     (defonce ^:private ml-dsa-implementation (atom nil))

     (defn set-ml-dsa-implementation!
       "Use an injected @noble/post-quantum ml_dsa65 implementation on CLJS.
       Pass nil to use Web Crypto. Both signature components remain required."
       [implementation]
       (reset! ml-dsa-implementation implementation))

     (defn- subtle [] (.-subtle (.-crypto js/globalThis)))
     (defn- promise-channel [promise]
       (let [channel (a/chan 1)
             settle (fn [value] (a/put! channel value) (a/close! channel))]
         (.then promise settle settle)
         channel))
     (defn- checked [value]
       (if (instance? js/Error value) (throw value) value))
     (defn- native-frame [message]
       (promise-channel
        (.then (.digest (subtle) "SHA-512" message)
               #(codec/concat-bytes [frame (js/Uint8Array. %)]))))
     (defn- native-keypair []
       (let [subtle (subtle)]
         (a/go
           (try
             (let [pair (checked (a/<! (promise-channel
                                        (.generateKey subtle "ML-DSA-65" true #js ["sign" "verify"]))))
                   seed (checked (a/<! (promise-channel (.exportKey subtle "raw-seed" (.-privateKey pair)))))
                   public (checked (a/<! (promise-channel (.exportKey subtle "raw-public" (.-publicKey pair)))))]
               {:private (js/Uint8Array. seed) :public (js/Uint8Array. public)})
             (catch :default error error)))))

     (defn- ml-keypair []
       (if-let [^js implementation @ml-dsa-implementation]
         (let [seed (core/random-bytes 32)]
           (a/go
             (try
               {:private seed :public (gobj/get (.keygen implementation seed) "publicKey")}
               (catch :default error error))))
         (native-keypair)))

     (defn- ml-operation [format key operation data signature]
       (if-let [^js implementation @ml-dsa-implementation]
         (a/go
           (try
             (if (= operation "verify")
               (.verify implementation signature data key #js {"context" label})
               (let [expanded (gobj/get (.keygen implementation key) "secretKey")]
                 (.sign implementation data expanded #js {"context" label})))
             (catch :default error error)))
         (let [subtle (subtle)]
           (promise-channel
            (.then (.importKey subtle format key "ML-DSA-65" false #js [operation])
                   (fn [k]
                     (let [algorithm #js {"name" "ML-DSA-65" "context" label}]
                       (if (= operation "verify")
                         (.verify subtle algorithm k signature data)
                         (.then (.sign subtle algorithm k data) #(js/Uint8Array. %))))))))))))

(defn generate-keypair
  "Generate a composite keypair. The private key holds two independent seeds."
  []
  #?(:clj (result-channel generate-keypair-sync)
     :cljs
     (a/go
       (try
         (let [ml (checked (a/<! (ml-keypair)))
               ed (checked (a/<! (ed/generate-keypair)))]
           {:private (codec/concat-bytes [(:private ml) (:private ed)])
            :public (codec/concat-bytes [(:public ml) (:public ed)])})
         (catch :default error error)))))

(defn sign [private-key message]
  #?(:clj (result-channel #(sign-sync private-key message))
     :cljs
     (a/go
       (try
         (require-size private-key private-key-size)
         (let [data (checked (a/<! (native-frame message)))
               ml (checked (a/<! (ml-operation "raw-seed" (slice private-key 0 32)
                                               "sign" data nil)))
               ed (checked (a/<! (ed/sign (slice private-key 32 private-key-size) data)))]
           (codec/concat-bytes [ml ed]))
         (catch :default error error)))))

(defn verify [public-key message signature]
  #?(:clj (result-channel #(verify-sync public-key message signature))
     :cljs
     (a/go
       (try
         (and (sized-bytes? public-key public-key-size)
              (sized-bytes? signature signature-size)
              (let [data (checked (a/<! (native-frame message)))
                    ed-ok? (checked (a/<! (ed/verify (slice public-key 1952 public-key-size)
                                                     data (slice signature 3309 signature-size))))]
                (and (true? ed-ok?)
                     (true? (checked (a/<! (ml-operation "raw-public" (slice public-key 0 1952)
                                                         "verify" data (slice signature 0 3309))))))))
         (catch :default error
           (if (= "DataError" (.-name (or (:error (ex-data error)) error)))
             false
             error))))))
