# frozen_string_literal: true

require "tmpdir"
require "tempfile"
require "stringio"

# Configure the app for an isolated test run BEFORE it is required
# (Sinatra reads these in its `configure` block at load time).
ENV["SQUIDDROP_DATA_DIR"]        = Dir.mktmpdir("squiddrop-test")
ENV["SQUIDDROP_DB"]              = File.join(ENV["SQUIDDROP_DATA_DIR"], "test.sqlite3")
ENV["SQUIDDROP_ADMIN_TOKEN"]     = "test-token"
ENV["SQUIDDROP_SESSION_SECRET"]  = "0" * 128
ENV["SQUIDDROP_ADMIN_ALLOW_CIDRS"] = "127.0.0.0/8,::1/128"
ENV["SQUIDDROP_BASE_URL"]        = "http://example.test"

require "minitest/autorun"
require "rack/test"
require_relative "../app"

class SquiddropTest < Minitest::Test
  include Rack::Test::Methods

  def app
    Squiddrop::App
  end

  def store
    Squiddrop::App.settings.store
  end

  def login!
    post "/login", token: "test-token"
    assert_includes [302, 303], last_response.status
  end

  def upload!(content:, **opts)
    tf = Tempfile.new("up")
    tf.binmode
    tf.write(content)
    tf.rewind
    params = { file: Rack::Test::UploadedFile.new(tf.path, "application/octet-stream", original_filename: "note.txt") }
    post "/upload", params.merge(opts)
    assert_equal 200, last_response.status
    last_response.body[%r{http://example\.test/d/[A-Za-z0-9_-]+}]
  end

  def token_of(url)
    url.split("/d/").last
  end

  def test_admin_requires_login
    get "/"
    assert_includes [302, 303], last_response.status
    assert_includes last_response.headers["Location"].to_s, "/login"
  end

  def test_upload_then_burn
    login!
    content = "secret-payload-" * 100
    url = upload!(content: content)
    refute_nil url
    get "/d/#{token_of(url)}"
    assert_equal 200, last_response.status
    assert_equal content, last_response.body
    get "/d/#{token_of(url)}" # second fetch
    assert_equal 404, last_response.status
  end

  def test_password_protected
    login!
    url = upload!(content: "pw-data", password: "s3cret")
    tok = token_of(url)
    get "/d/#{tok}"
    assert_equal 200, last_response.status
    assert_includes last_response.body, "Password required"
    post "/d/#{tok}", password: "wrong"
    assert_includes last_response.body, "Incorrect password"
    post "/d/#{tok}", password: "s3cret"
    assert_equal 200, last_response.status
    assert_equal "pw-data", last_response.body
  end

  def test_multi_download
    login!
    url = upload!(content: "multi", max_downloads: "2")
    tok = token_of(url)
    get "/d/#{tok}"
    assert_equal 200, last_response.status
    get "/d/#{tok}"
    assert_equal 200, last_response.status
    get "/d/#{tok}"
    assert_equal 404, last_response.status
  end

  def test_expiry_and_reap
    tok = store.create(StringIO.new("old"), filename: "old.txt",
                       content_type: "text/plain", ttl_seconds: -10, max_downloads: 1)
    assert_nil store.meta(tok)
    get "/d/#{tok}"
    assert_equal 404, last_response.status
    assert_operator store.reap!, :>=, 1
  end

  def test_healthz
    get "/healthz"
    assert_equal 200, last_response.status
    assert_equal "ok", last_response.body
  end
end
