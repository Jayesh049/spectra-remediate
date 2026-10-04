# Fixtures for the Ruby rules in a Rails controller.
class UsersController < ApplicationController
  def index
    # ruleid: aise.ruby.sqli.tainted-sql-string
    @users = User.where("name = '#{params[:name]}'")

    # ok: aise.ruby.sqli.tainted-sql-string
    @same = User.where(name: params[:name])

    # ok: aise.ruby.sqli.tainted-sql-string
    @bound = User.where("name = ?", params[:name])

    sort = params[:sort]
    # ruleid: aise.ruby.sqli.tainted-sql-string
    @sorted = User.order("created_at " + sort)

    # ok: aise.ruby.sqli.tainted-sql-string
    @recent = User.where("created_at > ?", 1.week.ago).order("created_at DESC")
  end

  def report
    year = params[:year]
    sql = <<~SQL
      SELECT count(*) FROM orders WHERE extract(year FROM created_at) = #{year}
    SQL
    # ruleid: aise.ruby.sqli.tainted-sql-string
    rows = ActiveRecord::Base.connection.execute(sql)

    limit = params[:limit].to_i
    # ok: aise.ruby.sqli.tainted-sql-string
    User.find_by_sql("SELECT * FROM users LIMIT #{limit}")
  end

  def show
    @user = User.find(params[:id])
    # ruleid: aise.ruby.xss.unescaped-output
    @bio = params[:bio].html_safe

    # ruleid: aise.ruby.xss.unescaped-output
    @banner = "<div class='banner'>#{params[:message]}</div>".html_safe

    # ok: aise.ruby.xss.unescaped-output
    @clean = sanitize(params[:bio]).html_safe

    # ok: aise.ruby.xss.unescaped-output
    @title = "<h1>Profile</h1>".html_safe
  end

  def download
    # ruleid: aise.ruby.path.tainted-path
    send_file Rails.root.join("uploads", params[:file])
  end

  def download_safe
    name = File.basename(params[:file])
    # ok: aise.ruby.path.tainted-path
    send_file Rails.root.join("uploads", name)
  end

  def export
    klass = params[:type]
    # ruleid: aise.ruby.codei.tainted-code
    model = klass.constantize

    # ruleid: aise.ruby.codei.tainted-code
    value = @user.send(params[:field])

    # ok: aise.ruby.codei.tainted-code
    name = @user.send(:name)
  end

  def restore
    # ruleid: aise.ruby.deserialize.tainted-load
    state = Marshal.load(Base64.decode64(cookies[:state]))

    # ok: aise.ruby.deserialize.tainted-load
    settings = YAML.load(File.read("config/settings.yml"))
  end
end
