# Fixtures for shared injection-more rules in Ruby (coverage wave 3).
require 'zip'

def search
  term = params[:q]
  # ruleid: aise.generic.redos.tainted-regex
  Regexp.new(term).match?('haystack')
end

def login
  user = params[:user]
  # ruleid: aise.generic.logi.tainted-log
  Rails.logger.info("Login attempt for #{user}")
end

def create_user
  # ruleid: aise.generic.massassign.whole-request
  User.update(params)
end

def avatar
  uploaded = params[:file]
  # ruleid: aise.generic.upload.client-file-name
  # ruleid: aise.ruby.path.tainted-path
  File.open(uploaded.original_filename, 'wb') { |f| f.write(uploaded.read) }
end

def unzip(path, dest)
  Zip::File.open(path) do |zip|
    zip.each do |entry|
      # ruleid: aise.generic.path.zip-slip
      entry.extract(dest + entry.name)
    end
  end
end