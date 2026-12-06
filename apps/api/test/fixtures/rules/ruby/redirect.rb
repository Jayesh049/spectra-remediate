# Wave-5 parity: open redirect sinks for Rails / Sinatra style.

def bad_redirect
  # ruleid: aise.ruby.redirect.tainted-url
  redirect_to params[:next]
end

def bad_sinatra
  # ruleid: aise.ruby.redirect.tainted-url
  redirect params[:to]
end

def ok_path
  # ok: aise.ruby.redirect.tainted-url
  redirect_to '/dashboard'
end

def ok_named
  # ok: aise.ruby.redirect.tainted-url
  redirect_to root_path
end
