# Fixtures for aise.generic.tls.verification-disabled and aise.generic.crypto.weak-password-hash in Ruby.
require 'digest'
require 'net/http'

def client(uri)
  http = Net::HTTP.new(uri.host, uri.port)
  http.use_ssl = true
  # ruleid: aise.generic.tls.verification-disabled
  http.verify_mode = OpenSSL::SSL::VERIFY_NONE
  http
end

def store(user, password)
  # ruleid: aise.generic.crypto.weak-password-hash
  user.password_digest = Digest::MD5.hexdigest(password)
end

def fingerprint(body)
  # ok: aise.generic.crypto.weak-password-hash
  Digest::SHA256.hexdigest(body)
end
