# Fixtures for the Ruby rules in a Sinatra app: commands, files, outbound calls, eval and XML.
require 'sinatra'
require 'net/http'
require 'nokogiri'
require 'shellwords'

get '/ping' do
  host = params[:host]
  # ruleid: aise.ruby.cmdi.tainted-command
  output = `ping -c 1 #{host}`

  # ruleid: aise.ruby.cmdi.tainted-command
  system "nslookup #{host}"

  # ok: aise.ruby.cmdi.tainted-command
  system("ping", "-c", "1", "example.com")

  # ok: aise.ruby.cmdi.tainted-command
  result = `ping -c 1 #{Shellwords.escape(host)}`
  output
end

get '/files/:name' do
  # ruleid: aise.ruby.path.tainted-path
  File.read(File.join("/srv/files", params[:name]))
end

get '/files-safe/:name' do
  # ok: aise.ruby.path.tainted-path
  File.read(File.join("/srv/files", File.basename(params[:name])))
end

get '/proxy' do
  url = params[:url]
  # ruleid: aise.ruby.ssrf.tainted-url
  Net::HTTP.get(URI(url))
end

get '/avatar' do
  # ok: aise.ruby.ssrf.tainted-url
  Net::HTTP.get(URI("https://avatars.example.com/#{params[:user]}"))
end

post '/calc' do
  # ruleid: aise.ruby.codei.tainted-code
  eval(params[:expression]).to_s
end

post '/import' do
  # ruleid: aise.ruby.xxe.entity-substitution
  doc = Nokogiri::XML(request.body.read) { |config| config.noent }
  doc.to_s
end

post '/tags' do
  tags = []
  params[:tags].each do |tag|
    tags << tag
  end
  # ruleid: aise.ruby.sqli.tainted-sql-string
  Tag.where("name IN ('#{tags.join("','")}')")
end
