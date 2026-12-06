# Fixtures for shared web-config rules in Ruby (coverage wave 3).
require 'net/http'
require 'jwt'

def fetch_remote
  # ruleid: aise.generic.transport.cleartext-url
  Net::HTTP.get(URI('http://api.example.com/data'))
end

def decode_token(token)
  # ruleid: aise.generic.auth.jwt-validation-disabled
  JWT.decode(token, nil, false)
end

def cors_bad
  # ruleid: aise.generic.config.cors-any-origin-credentials
  origins '*'
  resource '*', credentials: true
end

def session_cookie
  # ruleid: aise.generic.config.insecure-cookie
  cookies[:session_token] = 'abc'
end

class ApplicationController < ActionController::Base
  # ruleid: aise.generic.config.csrf-disabled
  skip_before_action :verify_authenticity_token
end

# ruleid: aise.generic.config.error-details-exposed
Rails.application.config.consider_all_requests_local = true