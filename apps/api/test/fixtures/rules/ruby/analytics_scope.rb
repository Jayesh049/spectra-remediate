# Rails named scope with a stabby lambda and bare ActiveRecord select (no leading `.`).
# Covers local taint into bare select; cross-file hits_by_ip is in ruby/scope_lambda/.
class Analytics < ApplicationRecord
  def self.report
    col = params[:field]
    # ruleid: aise.ruby.sqli.tainted-sql-string
    select("#{col}")

    # ok: aise.ruby.sqli.tainted-sql-string
    select(:id)

    # ok: aise.ruby.sqli.tainted-sql-string
    where(name: params[:name])
  end

  scope :hits_by_ip, ->(ip, col = "*") {
    # ruleid: aise.ruby.sqli.tainted-sql-string
    select("#{params[:field]}").where(ip_address: ip).order("id DESC")
  }
end
