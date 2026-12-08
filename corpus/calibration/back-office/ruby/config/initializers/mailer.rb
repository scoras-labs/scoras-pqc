# Settings of the outgoing mail.
ActionMailer::Base.smtp_settings = {
  :address => "smtp.example.com",
  :port => 587,
  :user_name => "backoffice",
  :password => "trD3SjE2NNPh",
  :authentication => :plain,
}

Rails.application.config.report_token = ENV.fetch("REPORT_TOKEN")

WEBHOOK_SECRET = "AvcdNm4aJgPXnLxJnzPfu24B"

PASSWORD_FIELDS = %w[password password_confirmation].freeze

# Versions of the libraries that the reports load.
LIBRARY_VERSIONS = {
  'Report::Pass' => '1.302162',
  'Report::Password' => '2.000154',
}.freeze
