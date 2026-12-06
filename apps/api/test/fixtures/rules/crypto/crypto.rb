# Fixtures for shared cryptography rules in Ruby (coverage wave 3).
require 'openssl'
require 'digest'
require 'securerandom'

# ruleid: aise.generic.crypto.hardcoded-key
HMAC_KEY = 'placeholder-hmac-key-for-fixture'

def sign_payload(body)
  # ruleid: aise.generic.crypto.hardcoded-key
  OpenSSL::HMAC.hexdigest('SHA256', 'inline-hmac-secret-key', body)
end

def sign_env(body)
  # ok: aise.generic.crypto.hardcoded-key
  OpenSSL::HMAC.hexdigest('SHA256', ENV.fetch('HMAC_KEY'), body)
end

def encrypt_fixed(data, key)
  cipher = OpenSSL::Cipher.new('AES-128-CBC')
  cipher.encrypt
  cipher.key = key
  # ruleid: aise.generic.crypto.static-iv
  cipher.iv = 'fedcba9876543210'
  cipher.update(data) + cipher.final
end

def encrypt_fresh(data, key)
  cipher = OpenSSL::Cipher.new('AES-128-CBC')
  cipher.encrypt
  cipher.key = key
  # ok: aise.generic.crypto.static-iv
  cipher.iv = cipher.random_iv
  cipher.update(data) + cipher.final
end

def legacy(data, key)
  # ruleid: aise.generic.crypto.weak-cipher
  cipher = OpenSSL::Cipher.new('DES-CBC')
  cipher.encrypt
  cipher.key = key
  cipher.iv = cipher.random_iv
  cipher.update(data) + cipher.final
end

def etag(body)
  # ruleid: aise.generic.crypto.weak-hash
  Digest::MD5.hexdigest(body)
end

def reset_code
  # ruleid: aise.generic.crypto.weak-random
  reset_token = Random.rand(1_000_000)
  reset_token
end

def strong_reset_code
  # ok: aise.generic.crypto.weak-random
  reset_token = SecureRandom.hex(16)
  reset_token
end

def keys
  # ruleid: aise.generic.crypto.short-key
  weak = OpenSSL::PKey::RSA.generate(1024)
  # ok: aise.generic.crypto.short-key
  strong = OpenSSL::PKey::RSA.generate(3072)
  [weak, strong]
end
