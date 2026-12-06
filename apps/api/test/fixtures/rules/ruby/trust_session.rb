# Wave-5 parity: request → session trust boundary.

def bad
  # ruleid: aise.ruby.trust.tainted-session
  session[:role] = params[:role]
end

def ok
  # ok: aise.ruby.trust.tainted-session
  session[:role] = 'user'
end
