# frozen_string_literal: true

require "sqlite3"
require "securerandom"
require "bcrypt"
require "fileutils"
require "digest"

module Squiddrop
  # Metadata + blob store for one-time (burn-after-download) files.
  #
  # Concurrency: a single SQLite connection guarded by a Mutex (the app runs
  # Puma in single mode). Claiming a download is also a *conditional* UPDATE,
  # so even with separate connections only one request can ever take the last
  # slot — no file is handed out twice.
  class Store
    TOKEN_BYTES = 32
    CHUNK = 1024 * 1024

    def initialize(db_path:, data_dir:)
      @data_dir = data_dir
      FileUtils.mkdir_p(@data_dir)
      @mutex = Mutex.new
      @db = SQLite3::Database.new(db_path)
      @db.busy_timeout = 5000
      @db.results_as_hash = true
      @db.execute("PRAGMA journal_mode=WAL")
      @db.execute("PRAGMA synchronous=NORMAL")
      migrate!
    end

    def path_for(stored_name)
      File.join(@data_dir, stored_name)
    end

    # Stream an uploaded IO to disk and record it. Returns the share token.
    def create(io, filename:, content_type:, ttl_seconds:, password: nil, max_downloads: 1)
      stored = SecureRandom.hex(16)
      dest = path_for(stored)
      size = 0
      sha = Digest::SHA256.new
      File.open(dest, "wb") do |out|
        (io.rewind if io.respond_to?(:rewind)) rescue nil
        while (chunk = io.read(CHUNK))
          out.write(chunk)
          sha.update(chunk)
          size += chunk.bytesize
        end
      end
      token = SecureRandom.urlsafe_base64(TOKEN_BYTES)
      pw = (password && !password.empty?) ? BCrypt::Password.create(password) : nil
      now = Time.now.to_i
      sync do
        @db.execute(
          "INSERT INTO drops (token, filename, stored_name, size, content_type, sha256, " \
          "password_hash, max_downloads, download_count, created_at, expires_at, deleted) " \
          "VALUES (?,?,?,?,?,?,?,?,0,?,?,0)",
          [token, filename, stored, size, content_type, sha.hexdigest, pw,
           [max_downloads.to_i, 1].max, now, now + ttl_seconds.to_i]
        )
      end
      token
    rescue StandardError
      File.delete(dest) if dest && File.exist?(dest)
      raise
    end

    # Non-mutating lookup. Returns nil if missing, deleted, expired or exhausted.
    def meta(token)
      row = sync { @db.get_first_row("SELECT * FROM drops WHERE token = ? AND deleted = 0", [token]) }
      return nil if row.nil?
      return nil if row["expires_at"] <= Time.now.to_i
      return nil if row["download_count"] >= row["max_downloads"]
      row
    end

    def password?(row)
      h = row && row["password_hash"]
      !h.nil? && !h.empty?
    end

    def password_ok?(row, password)
      return true unless password?(row)
      return false if password.nil? || password.empty?
      BCrypt::Password.new(row["password_hash"]) == password
    rescue BCrypt::Errors::InvalidHash
      false
    end

    # Atomically take one download slot. Returns the updated row, or nil if
    # there was nothing left to take (gone / expired / already exhausted).
    def claim(token)
      sync do
        @db.execute(
          "UPDATE drops SET download_count = download_count + 1 " \
          "WHERE token = ? AND deleted = 0 AND expires_at > ? AND download_count < max_downloads",
          [token, Time.now.to_i]
        )
        return nil if @db.changes.zero?

        @db.get_first_row("SELECT * FROM drops WHERE token = ?", [token])
      end
    end

    def last?(row)
      row["download_count"] >= row["max_downloads"]
    end

    # Delete the blob and mark the row consumed. Idempotent.
    def burn(token)
      sync do
        row = @db.get_first_row("SELECT * FROM drops WHERE token = ?", [token])
        return if row.nil?

        p = path_for(row["stored_name"])
        File.delete(p) if File.exist?(p)
        @db.execute("UPDATE drops SET deleted = 1 WHERE token = ?", [token])
      end
    end
    alias revoke burn

    def list_active
      sync do
        @db.execute(
          "SELECT * FROM drops WHERE deleted = 0 AND expires_at > ? AND download_count < max_downloads " \
          "ORDER BY created_at DESC",
          [Time.now.to_i]
        )
      end
    end

    # Reap expired / exhausted rows and their blobs. Returns the count reaped.
    def reap!
      sync do
        stale = @db.execute(
          "SELECT token, stored_name FROM drops WHERE deleted = 0 AND " \
          "(expires_at <= ? OR download_count >= max_downloads)",
          [Time.now.to_i]
        )
        stale.each do |r|
          p = path_for(r["stored_name"])
          File.delete(p) if File.exist?(p)
          @db.execute("UPDATE drops SET deleted = 1 WHERE token = ?", [r["token"]])
        end
        stale.length
      end
    end

    private

    def sync(&blk)
      @mutex.synchronize(&blk)
    end

    def migrate!
      sync do
        @db.execute(<<~SQL)
          CREATE TABLE IF NOT EXISTS drops (
            token          TEXT PRIMARY KEY,
            filename       TEXT NOT NULL,
            stored_name    TEXT NOT NULL,
            size           INTEGER NOT NULL,
            content_type   TEXT NOT NULL,
            sha256         TEXT,
            password_hash  TEXT,
            max_downloads  INTEGER NOT NULL DEFAULT 1,
            download_count INTEGER NOT NULL DEFAULT 0,
            created_at     INTEGER NOT NULL,
            expires_at     INTEGER NOT NULL,
            deleted        INTEGER NOT NULL DEFAULT 0
          )
        SQL
      end
    end
  end
end
