# syntax=docker/dockerfile:1
FROM ruby:3.3-slim AS build

RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential pkg-config \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY Gemfile Gemfile.lock ./
RUN bundle config set --local without 'development test' \
 && bundle install --jobs 4

COPY . .

FROM ruby:3.3-slim

RUN useradd --create-home --uid 1000 app \
 && mkdir -p /data && chown app:app /data

WORKDIR /app
COPY --from=build /usr/local/bundle /usr/local/bundle
COPY --from=build /app /app

ENV RACK_ENV=production \
    PORT=8080 \
    SQUIDDROP_DATA_DIR=/data \
    SQUIDDROP_DB=/data/squiddrop.sqlite3

USER app
EXPOSE 8080
VOLUME ["/data"]

CMD ["bundle", "exec", "puma", "-C", "config/puma.rb"]
