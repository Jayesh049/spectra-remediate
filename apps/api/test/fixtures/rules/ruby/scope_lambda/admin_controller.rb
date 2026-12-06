class AdminController < ApplicationController
  def analytics
    fields = params[:field]
    Analytics.hits_by_ip(params[:ip], fields)
  end
end
