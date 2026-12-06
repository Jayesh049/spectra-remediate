# Wave-5 parity: Mongo NoSQL injection + ERB SSTI.
# Uses Mongo::Collection-style receivers (requireInFile looks for Mongo:: / Mongoid).

require 'erb'
require 'json'
require 'mongo'

def bad_mongo(coll, body)
  # ruleid: aise.ruby.nosqli.tainted-filter
  coll.find(JSON.parse(body))
end

def bad_where(scope, expr)
  # ruleid: aise.ruby.nosqli.tainted-filter
  scope.where('$where' => expr)
end

def bad_erb(params)
  # ruleid: aise.ruby.ssti.tainted-template
  ERB.new(params[:template]).result(binding)
end

def ok_erb_file
  # ok: aise.ruby.ssti.tainted-template
  ERB.new(File.read('welcome.html.erb')).result(binding)
end

def ok_mongo(coll, name)
  # ok: aise.ruby.nosqli.tainted-filter
  coll.find(name: name)
end
