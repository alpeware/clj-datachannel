/**
 * @externs
 * Node.js node:crypto externs for clj-datachannel (DTLS 1.2 + RFC 9147 DTLS 1.3)
 * so Closure Compiler :advanced builds never mangle crypto methods or constants
 * even when compiled without downstream application externs.
 */

var NodeCryptoModule = {};
NodeCryptoModule.createHash = function(alg) {};
NodeCryptoModule.createHmac = function(alg, key) {};
NodeCryptoModule.createCipheriv = function(alg, key, iv) {};
NodeCryptoModule.createDecipheriv = function(alg, key, iv) {};
NodeCryptoModule.createECDH = function(curve) {};
NodeCryptoModule.createPublicKey = function(opts) {};
NodeCryptoModule.createPrivateKey = function(opts) {};
NodeCryptoModule.diffieHellman = function(opts) {};
NodeCryptoModule.generateKeyPairSync = function(type, opts) {};
NodeCryptoModule.randomBytes = function(size) {};
NodeCryptoModule.sign = function(alg, data, key) {};
NodeCryptoModule.verify = function(alg, data, key, sig) {};
NodeCryptoModule.constants = {
  RSA_PKCS1_PSS_PADDING: 0,
  RSA_PSS_SALTLEN_DIGEST: 0
};

/** @constructor */
NodeCryptoModule.X509Certificate = function(buf) {};
NodeCryptoModule.X509Certificate.prototype.publicKey;
NodeCryptoModule.X509Certificate.prototype.raw;
NodeCryptoModule.X509Certificate.prototype.toString = function() {};

var NodeCryptoKeyObject = {};
NodeCryptoKeyObject.asymmetricKeyType;
NodeCryptoKeyObject.publicKey;
NodeCryptoKeyObject.privateKey;
NodeCryptoKeyObject.export = function(opts) {};

var NodeCryptoCipher = {};
NodeCryptoCipher.setAutoPadding = function(autoPadding) {};
NodeCryptoCipher.setAAD = function(buf, opts) {};
NodeCryptoCipher.setAuthTag = function(buf) {};
NodeCryptoCipher.getAuthTag = function() {};
NodeCryptoCipher.update = function(data, inEnc, outEnc) {};
NodeCryptoCipher.final = function(outEnc) {};
NodeCryptoCipher.digest = function(enc) {};

var NodeCryptoECDH = {};
NodeCryptoECDH.generateKeys = function() {};
NodeCryptoECDH.getPublicKey = function() {};
NodeCryptoECDH.computeSecret = function(otherPub) {};

var NodeBuffer = {};
NodeBuffer.from = function(x, enc) {};
NodeBuffer.alloc = function(n) {};
NodeBuffer.concat = function(list) {};
NodeBuffer.prototype.subarray = function(a, b) {};
NodeBuffer.prototype.equals = function(other) {};
NodeBuffer.prototype.copy = function(target, targetStart, sourceStart, sourceEnd) {};
NodeBuffer.prototype.readUInt8 = function(off) {};
NodeBuffer.prototype.readUInt16BE = function(off) {};
NodeBuffer.prototype.readUInt32BE = function(off) {};
NodeBuffer.prototype.readUIntBE = function(off, len) {};
NodeBuffer.prototype.writeUInt8 = function(v, off) {};
NodeBuffer.prototype.writeUInt16BE = function(v, off) {};
NodeBuffer.prototype.writeUInt32BE = function(v, off) {};
NodeBuffer.prototype.writeUIntBE = function(v, off, len) {};
