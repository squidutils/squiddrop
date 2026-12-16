# frozen_string_literal: true

require "sinatra/base"
require "securerandom"
require "ipaddr"
require "rack"
require_relative "lib/squiddrop/store"

module Squiddrop
  # Streams a file, then runs a callback (the "burn") once the body is fully
  # sent or the connection closes. Rack guarantees #close is called, so a
  # one-shot drop is deleted even if the client disconnects mid-download.
  class BurnBody
    def initialize(path, on_close)
      @path = path
      @on_close = on_close
    end

    def each
      File.open(@path, "rb") do |f|
        while (chunk = f.read(64 * 1024))
          yield chunk
        end
      end
    rescue Errno::ENOENT
      nil
    end

    def close
      @on_close.call
    rescue StandardError
      nil
    end
  end

  class App < Sinatra::Base
    SESSION_SECRET = ENV.fetch("SQUIDDROP_SESSION_SECRET") { SecureRandom.hex(64) }

    # "90s" / "15m" / "6h" / "7d" / "2w" / plain seconds -> seconds (or nil).
    def self.parse_duration(str)
      m = str.to_s.strip.match(/\A(\d+)\s*([smhdw]?)\z/)
      return nil unless m

      unit = { "" => 1, "s" => 1, "m" => 60, "h" => 3600, "d" => 86_400, "w" => 604_800 }[m[2]]
      m[1].to_i * unit
    end

    def self.parse_cidrs(str)
      str.to_s.split(",").map(&:strip).reject(&:empty?).filter_map do |c|
        IPAddr.new(c)
      rescue StandardError
        nil
      end
    end

    configure do
      set :root, File.expand_path(__dir__)
      set :views, File.join(settings.root, "views")
      set :public_folder, File.join(settings.root, "public")
      set :show_exceptions, false
      set :dump_errors, true
      set :raise_errors, false
      set :logging, true
      # The Host varies (public hostname via the proxy, or IP:port for admin)
      # and is validated upstream by the reverse proxy + firewall, so Sinatra's
      # host-authorization check only gets in the way. An empty permitted_hosts
      # disables it; other Rack::Protection middleware stays on.
      set :host_authorization, permitted_hosts: []

      data_dir = ENV.fetch("SQUIDDROP_DATA_DIR") { File.join(settings.root, "data") }
      db_path  = ENV.fetch("SQUIDDROP_DB") { File.join(data_dir, "squiddrop.sqlite3") }
      set :store, Store.new(db_path: db_path, data_dir: data_dir)

      set :admin_token, ENV["SQUIDDROP_ADMIN_TOKEN"]
      set :max_size, ENV.fetch("SQUIDDROP_MAX_SIZE_MB", "2048").to_i * 1024 * 1024
      set :default_ttl, (parse_duration(ENV.fetch("SQUIDDROP_DEFAULT_TTL", "7d")) || 604_800)
      set :base_url, ENV["SQUIDDROP_BASE_URL"]
      set :admin_cidrs, parse_cidrs(
        ENV.fetch("SQUIDDROP_ADMIN_ALLOW_CIDRS",
                  "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16")
      )

      reaper = settings.store
      Thread.new do
        loop do
          sleep 300
          begin
            reaper.reap!
          rescue StandardError
            nil
          end
        end
      end
    end

    use Rack::Session::Cookie,
        key: "squiddrop.session",
        secret: SESSION_SECRET,
        same_site: :lax,
        httponly: true,
        expire_after: 8 * 3600

    helpers do
      def store
        settings.store
      end

      # The raw TCP peer. The admin gate must NOT trust X-Forwarded-For, which
      # a public client could spoof; admin access is direct over the LAN/VPN.
      def peer_ip
        request.env["REMOTE_ADDR"].to_s.sub(/\A::ffff:/, "")
      end

      def admin_ip_ok?
        ip = begin
          IPAddr.new(peer_ip)
        rescue StandardError
          nil
        end
        return false if ip.nil?

        settings.admin_cidrs.any? { |c| c.include?(ip) }
      end

      def admin?
        session[:admin] == true
      end

      def require_admin!
        halt(404, erb(:notfound)) unless admin_ip_ok? # hide the admin surface entirely off-net
        redirect("/login") unless admin?
      end

      def secure_eq(given, expected)
        given = given.to_s.b
        expected = expected.to_s.b
        return false if expected.empty? || given.bytesize != expected.bytesize

        Rack::Utils.secure_compare(given, expected)
      end

      def share_url(token)
        base = (settings.base_url && !settings.base_url.empty?) ? settings.base_url : request.base_url
        "#{base.to_s.chomp('/')}/d/#{token}"
      end

      def header_filename(name)
        name.to_s.gsub(/[\r\n"\\]/, "_")
      end

      def human_size(bytes)
        units = %w[B KB MB GB TB]
        n = bytes.to_f
        i = 0
        while n >= 1024 && i < units.length - 1
          n /= 1024
          i += 1
        end
        format("%.1f %s", n, units[i])
      end

      def time_left(expires_at)
        secs = expires_at.to_i - Time.now.to_i
        return "expired" if secs <= 0
        return "#{secs / 86_400}d" if secs >= 86_400
        return "#{secs / 3600}h" if secs >= 3600
        return "#{secs / 60}m" if secs >= 60

        "#{secs}s"
      end

      # Validate, atomically claim, and stream a drop. Burns it when the last
      # slot is taken. Returns an erb page for the password / not-found paths.
      def deliver(token, password)
        meta = store.meta(token)
        halt(404, erb(:notfound)) if meta.nil?

        if store.password?(meta)
          return erb(:password, locals: { token: token, error: nil }) if password.nil?
          unless store.password_ok?(meta, password)
            return erb(:password, locals: { token: token, error: "Incorrect password." })
          end
        end

        claimed = store.claim(token)
        halt(404, erb(:notfound)) if claimed.nil?

        path = store.path_for(claimed["stored_name"])
        unless File.exist?(path)
          store.burn(token)
          halt(404, erb(:notfound))
        end

        burn_after = store.last?(claimed)
        st = store
        tok = token

        ctype = claimed["content_type"].to_s
        response.headers["Content-Type"] = ctype.empty? ? "application/octet-stream" : ctype
        response.headers["Content-Disposition"] =
          "attachment; filename=\"#{header_filename(claimed['filename'])}\"; " \
          "filename*=UTF-8''#{Rack::Utils.escape(claimed['filename'])}"
        response.headers["Content-Length"] = File.size(path).to_s
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"

        BurnBody.new(path, -> { st.burn(tok) if burn_after })
      end
    end

    # -------- public: download (the only surface a reverse proxy should expose) --------
    get "/d/:token" do
      deliver(params[:token], nil)
    end

    post "/d/:token" do
      deliver(params[:token], params[:password])
    end

    # Liveness check for the deploy health-gate / monitoring. Reveals nothing
    # and is not proxied publicly (the reverse proxy only forwards /d/...).
    get "/healthz" do
      content_type "text/plain"
      "ok"
    end

    # -------- admin: upload / manage (LAN/VPN only) --------
    get "/login" do
      halt(404, erb(:notfound)) unless admin_ip_ok?
      erb :login, locals: { error: nil }
    end

    post "/login" do
      halt(404, erb(:notfound)) unless admin_ip_ok?
      if settings.admin_token && secure_eq(params[:token], settings.admin_token)
        session[:admin] = true
        redirect "/"
      else
        erb :login, locals: { error: "Invalid token." }
      end
    end

    post "/logout" do
      session.clear
      redirect "/login"
    end

    get "/" do
      require_admin!
      erb :upload, locals: { drops: store.list_active }
    end

    post "/upload" do
      require_admin!

      if request.content_length && request.content_length.to_i > settings.max_size + (1 << 20)
        halt(413, "File exceeds the size limit.")
      end

      file = params[:file]
      halt(400, "No file.") unless file.is_a?(Hash) && file[:tempfile] && file[:filename]

      tempfile = file[:tempfile]
      halt(413, "File exceeds the size limit.") if tempfile.size > settings.max_size

      ttl = if params[:ttl].to_s.empty?
              settings.default_ttl
            else
              self.class.parse_duration(params[:ttl]) || settings.default_ttl
            end
      maxd = params[:max_downloads].to_s.empty? ? 1 : params[:max_downloads].to_i

      token = store.create(
        tempfile,
        filename: File.basename(file[:filename].to_s),
        content_type: (file[:type] || "application/octet-stream"),
        ttl_seconds: ttl,
        password: params[:password],
        max_downloads: maxd
      )
      erb :created, locals: { url: share_url(token) }
    end

    post "/revoke/:token" do
      require_admin!
      store.revoke(params[:token])
      redirect "/"
    end

    not_found do
      erb :notfound
    end

    error do
      status 500
      "Internal error."
    end
  end
end
