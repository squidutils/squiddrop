# frozen_string_literal: true

port ENV.fetch("PORT", "8080")
environment ENV.fetch("RACK_ENV", "production")

# Single process on purpose: the SQLite store is one mutex-guarded connection.
# A handful of threads is ample for a personal, low-concurrency file drop.
workers 0
threads 1, Integer(ENV.fetch("SQUIDDROP_THREADS", "5"))
