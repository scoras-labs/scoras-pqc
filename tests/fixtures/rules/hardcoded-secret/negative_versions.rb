# must not fire: versions of libraries, and a reference
VERSIONS = {
  'Report::Pass' => '1.302162',
  'Report::Password' => '2.000154',
}
SMTP = { :password => ENV.fetch("SMTP_PASSWORD") }
