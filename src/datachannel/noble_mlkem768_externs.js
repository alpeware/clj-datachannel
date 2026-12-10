/**
 * Closure Compiler externs for vendored @noble/post-quantum@0.8.0 ML-KEM-768 bundle.
 * @externs
 */
var __BITECHO_NOBLE_MLKEM768__ = {
  /**
   * @param {Uint8Array=} seed
   * @return {{publicKey: Uint8Array, secretKey: Uint8Array}}
   */
  keygen: function(seed) {},
  /**
   * @param {Uint8Array} publicKey
   * @param {Uint8Array=} msg
   * @return {{cipherText: Uint8Array, sharedSecret: Uint8Array}}
   */
  encapsulate: function(publicKey, msg) {},
  /**
   * @param {Uint8Array} cipherText
   * @param {Uint8Array} secretKey
   * @return {Uint8Array}
   */
  decapsulate: function(cipherText, secretKey) {},
  lengths: {
    publicKey: 1184,
    secretKey: 2400,
    cipherText: 1088,
    sharedSecret: 32
  }
};
