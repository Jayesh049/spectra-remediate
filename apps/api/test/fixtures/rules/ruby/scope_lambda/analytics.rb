class Analytics < ApplicationRecord
  scope :hits_by_ip, ->(ip, col = "*") {
    # ruleid: aise.ruby.sqli.tainted-sql-string
    select("#{col}").where(ip_address: ip).order("id DESC")
  }
end
