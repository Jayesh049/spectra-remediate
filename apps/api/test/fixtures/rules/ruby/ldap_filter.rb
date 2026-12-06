# Wave-5 parity: LDAP filter injection (net-ldap style).

require 'net/ldap'

def bad_search(ldap, uid)
  # ruleid: aise.ruby.ldapi.tainted-filter
  ldap.search(base: 'dc=example,dc=com', filter: "(uid=#{uid})")
end

def ok_eq(ldap, uid)
  # ok: aise.ruby.ldapi.tainted-filter
  ldap.search(base: 'dc=example,dc=com', filter: Net::LDAP::Filter.eq('uid', uid))
end
