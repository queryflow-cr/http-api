require "crypto/subtle"
require "http/server"
require "http/web_socket"
require "json"
require "openssl"
require "socket"
require "sync"
require "queryflow-engine"
require "queryflow-metrics"
require "queryflow-connectors"
require "arrow-ipc"
require "queryflow-otel"

module QueryFlow
  # Hardened HTTP, Server-Sent Events (SSE), WebSocket, and PromQL/Grafana
  # SQL query and streaming API gateway over Crystal's stdlib `HTTP::Server`.
  #
  # ```
  # require "queryflow-http-api"
  #
  # session = QueryFlow::Session.new
  # server = QueryFlow::HttpApi::Server.new(session, host: "127.0.0.1", port: 0)
  # bound_port = server.start
  # puts "Listening on http://127.0.0.1:#{bound_port}"
  # server.stop
  # ```
  module HttpApi
    # Semantic version of the `queryflow-http-api` server implementation.
    VERSION = "0.1.0"

    # Supported output encodings for `POST /v1/sql`.
    enum OutputFormat : UInt8
      # JSON object containing column metadata and row arrays (`application/json`).
      Json
      # Newline-delimited JSON objects (`application/x-ndjson`).
      Ndjson
      # RFC 4180 CSV with header row (`text/csv`).
      Csv
      # Apache Arrow IPC Stream (`application/vnd.apache.arrow.stream`).
      ArrowStream
    end

    # Wraps a `RecordBatchStream` with a single already-fetched `RecordBatch` so
    # HTTP handlers can validate first-batch execution & query budgets before
    # committing `200 OK` response headers, while guaranteeing deterministic release.
    private class PrefetchedStream < RecordBatchStream
      @first : Arrow::RecordBatch?
      @inner : RecordBatchStream

      # Wraps an optional prefetched `first` batch in front of `inner`.
      def initialize(@first : Arrow::RecordBatch?, @inner : RecordBatchStream)
      end

      # Returns the output Arrow schema of the underlying stream.
      def schema : Arrow::Schema
        @inner.schema
      end

      # Yields the prefetched first batch once, then delegates to the underlying stream.
      def next_message : StreamMessage
        if fb = @first
          @first = nil
          return fb
        end
        @inner.next_message
      end

      # Releases any unconsumed prefetched batch and closes the underlying stream.
      def close : Nil
        if fb = @first
          @first = nil
          fb.release
        end
        @inner.close
      end
    end

    # Tracks an active SSE or WebSocket streaming query so `#stop` can cancel and
    # wait for deterministic cleanup of all off-GC buffers.
    private class ActiveStream
      # Cancellation token triggered when the client disconnects or the server stops.
      getter cancellation : CancellationToken
      # Underlying query result stream owned by this active connection.
      getter stream : RecordBatchStream
      # Channel closed once the streaming handler finishes cleanup.
      getter done : Channel(Nil)

      # Creates an `ActiveStream` handle for tracking a live SSE or WebSocket query.
      def initialize(@cancellation : CancellationToken, @stream : RecordBatchStream)
        @done = Channel(Nil).new(1)
      end

      # Cancels the active query and closes its underlying stream.
      def cancel : Nil
        @cancellation.cancel
        @stream.close
      end

      # Signals that the streaming handler has completed cleanup.
      def mark_done : Nil
        @done.close
      end
    end

    # Hardened HTTP, Server-Sent Events (SSE), WebSocket, and Prometheus/Grafana
    # Query & Streaming SQL API Server over Crystal stdlib `HTTP::Server`.
    #
    # Endpoints:
    # - `GET /health` -> `200 OK` JSON status & version
    # - `GET /v1/tables` -> `200 OK` JSON catalog/schema/table & column listing
    # - `GET /metrics` -> `200 OK` Prometheus text exposition (`0.0.4`) + optional `UsageMeter`
    # - `POST /v1/sql` -> streams SQL results (JSON, NDJSON, CSV, Apache Arrow IPC Stream) chunk-by-chunk
    # - `GET /v1/stream?sql=...` -> SSE live rows / `EMIT CHANGES` deltas with `id:` / `Last-Event-ID` cursor resume & `: keepalive`
    # - `GET /v1/ws?sql=...` -> WebSocket live rows / `EMIT CHANGES` deltas with ping/pong heartbeats
    # - `GET|POST /api/v1/query`, `/api/v1/query_range`, `/api/v1/labels`, `/api/v1/label/:name/values`, `/api/v1/series` -> PromQL/Grafana API
    # - `POST /api/v1/write` -> Prometheus Remote-Write (Snappy Protobuf) ingestion
    #
    # ```
    # session = QueryFlow::Session.new
    # server = QueryFlow::HttpApi::Server.new(
    #   session,
    #   host: "127.0.0.1",
    #   port: 8080,
    #   auth_token: ENV["QUERYFLOW_API_TOKEN"]?,
    # )
    # server.start
    # server.stop
    # ```
    class Server
      # Default maximum raw HTTP request body size accepted by endpoints (16 MiB).
      DEFAULT_MAX_BODY_BYTES = 16_i64 * 1024_i64 * 1024_i64
      # Default maximum decompressed request payload size allowed for compressed uploads (64 MiB).
      DEFAULT_MAX_DECOMPRESSED_BYTES = 64_i64 * 1024_i64 * 1024_i64

      # Underlying QueryFlow SQL `Session` used to plan and execute queries.
      getter session : QueryFlow::Session
      # Network host address to bind the HTTP/HTTPS listener to.
      getter host : String
      # Query metrics registry exposed via `GET /metrics`.
      getter registry : Metrics::QueryRegistry
      # Optional static bearer token required on protected endpoints.
      getter auth_token : String?
      # Optional pluggable authentication provider for multi-tenant request verification.
      getter auth_provider : Security::AuthProvider?
      # Optional per-tenant query quota enforcer.
      getter quota_enforcer : Security::QuotaEnforcer?
      # Optional usage meter recording billed query metrics for Prometheus exposition.
      getter usage_meter : Security::UsageMeter?
      # Optional TLS server context; when present the server listens over HTTPS.
      getter ssl_context : OpenSSL::SSL::Context::Server?
      # Maximum accepted raw HTTP request body size in bytes.
      getter max_body_bytes : Int64
      # Maximum accepted decompressed payload size in bytes.
      getter max_decompressed_bytes : Int64
      # Optional default execution timeout applied to SQL queries.
      getter query_timeout : Time::Span?
      # Interval between SSE `: keepalive` heartbeat comments on `/v1/stream`.
      getter sse_keepalive_interval : Time::Span
      # Interval between WebSocket ping frames on `/v1/ws`.
      getter ws_ping_interval : Time::Span
      # Table name queried by the embedded PromQL engine for metrics data.
      getter metrics_table : String
      # Optional OpenTelemetry ingest hub wired to `POST /api/v1/write`.
      getter otel_hub : Otel::OtelIngestHub?
      # Optional series store used for PromQL label and series metadata lookups.
      getter series_store : Otel::SeriesStore?

      @configured_port : Int32
      @bound_port : Int32 = 0
      @server : HTTP::Server? = nil
      @ws_handler : HTTP::WebSocketHandler? = nil
      @promql_handler : Otel::PromQL::HttpApiHandler
      @running = Atomic(Bool).new(false)
      @stopped = Atomic(Bool).new(false)
      @active_mutex = Sync::Mutex.new
      @active_streams = [] of ActiveStream
      @query_seq = Atomic(Int64).new(0_i64)

      # Creates a new HTTP/SSE/WebSocket/PromQL API server wrapping `session`.
      #
      # Pass `port: 0` to bind an ephemeral OS-assigned port, then inspect
      # `#port` or `#base_url` after calling `#start`.
      #
      # ```
      # session = QueryFlow::Session.new
      # server = QueryFlow::HttpApi::Server.new(
      #   session,
      #   host: "127.0.0.1",
      #   port: 0,
      #   query_timeout: 30.seconds,
      # )
      # ```
      def initialize(
        @session : QueryFlow::Session,
        @host : String = "127.0.0.1",
        port : Int32 = 0,
        @registry : Metrics::QueryRegistry = Metrics::QueryRegistry.new,
        @auth_token : String? = nil,
        @auth_provider : Security::AuthProvider? = nil,
        @quota_enforcer : Security::QuotaEnforcer? = nil,
        @usage_meter : Security::UsageMeter? = nil,
        @ssl_context : OpenSSL::SSL::Context::Server? = nil,
        @max_body_bytes : Int64 = DEFAULT_MAX_BODY_BYTES,
        @max_decompressed_bytes : Int64 = DEFAULT_MAX_DECOMPRESSED_BYTES,
        @query_timeout : Time::Span? = nil,
        @sse_keepalive_interval : Time::Span = 15.seconds,
        @ws_ping_interval : Time::Span = 15.seconds,
        @metrics_table : String = "otel_metrics",
        @otel_hub : Otel::OtelIngestHub? = nil,
        @series_store : Otel::SeriesStore? = nil,
        promql_query_runner : Otel::PromQL::Engine::QueryRunner? = nil,
      )
        @configured_port = port
        prom_engine = Otel::PromQL::Engine.new(
          @session,
          metrics_table: @metrics_table,
          series_store: @series_store || @otel_hub.try(&.series_store),
          query_runner: promql_query_runner,
        )
        @promql_handler = Otel::PromQL::HttpApiHandler.new(prom_engine)
      end

      # Returns the bound TCP port (or configured port before `#start`).
      def port : Int32
        @bound_port > 0 ? @bound_port : @configured_port
      end

      # Returns `"https"` if an `OpenSSL::SSL::Context::Server` is configured, else `"http"`.
      def scheme : String
        @ssl_context ? "https" : "http"
      end

      # Returns the full `http(s)://host:port` base URL of the server.
      def base_url : String
        "#{scheme}://#{@host}:#{port}"
      end

      # Returns `true` while the server accept loop is running and not yet stopped.
      def running? : Bool
        @running.get && !@stopped.get
      end

      # Binds the HTTP/HTTPS listener synchronously so `#port` and `#base_url` are
      # immediately known, then spawns the accept loop in a background fiber.
      def start : Int32
        return port if @running.swap(true)
        @stopped.set(false)

        @ws_handler = HTTP::WebSocketHandler.new do |ws, ctx|
          handle_ws_session(ws, ctx)
        end

        server = HTTP::Server.new do |context|
          handle_request(context)
        end

        address = if ssl = @ssl_context
                    server.bind_tls(@host, @configured_port, ssl)
                  else
                    server.bind_tcp(@host, @configured_port)
                  end
        @bound_port = address.port
        @server = server

        @session.runtime_env.spawn_work do
          begin
            server.listen
          rescue IO::Error | Socket::Error
          ensure
            @running.set(false)
          end
        end

        Fiber.yield
        @bound_port
      end

      # Stops the HTTP server cleanly, cancels all active streaming queries,
      # and waits for their deterministic off-GC buffer cleanup to complete.
      def stop : Nil
        return if @stopped.swap(true)
        @running.set(false)

        if srv = @server
          @server = nil
          begin
            srv.close
          rescue IO::Error | Socket::Error
          end
        end

        streams = @active_mutex.synchronize { @active_streams.dup }
        streams.each(&.cancel)

        streams.each do |active|
          select
          when active.done.receive?
          when timeout(2.seconds)
          end
        end
      end

      # Top-level HTTP request router handling health checks, authentication, and API endpoints.
      private def handle_request(context : HTTP::Server::Context) : Nil
        req = context.request
        res = context.response
        path = req.path
        method = req.method

        # Public health check endpoint
        if path == "/health"
          unless method == "GET"
            write_json_error(res, HTTP::Status::METHOD_NOT_ALLOWED, "Method Not Allowed")
            return
          end
          res.status = HTTP::Status::OK
          res.content_type = "application/json"
          JSON.build(res) do |json|
            json.object do
              json.field "status", "ok"
              json.field "version", VERSION
            end
          end
          return
        end

        # Determine required role (Ingest for /api/v1/write, Query for all read/SQL endpoints)
        required_role = path == "/api/v1/write" ? Security::Role::Ingest : Security::Role::Query

        tenant_ctx : Security::TenantContext? = nil
        if provider = @auth_provider
          begin
            tenant_ctx = provider.authenticate_http(req.headers, required_role)
          rescue ex : Security::AuthenticationError
            res.headers["WWW-Authenticate"] = "Bearer"
            write_json_error(res, HTTP::Status::UNAUTHORIZED, ex.message || "Unauthorized")
            return
          rescue ex : Security::AuthorizationError
            write_json_error(res, HTTP::Status::FORBIDDEN, ex.message || "Forbidden")
            return
          end
        elsif !authorized_legacy?(req)
          res.headers["WWW-Authenticate"] = "Bearer"
          write_json_error(res, HTTP::Status::UNAUTHORIZED, "Unauthorized")
          return
        end

        tenant_id = tenant_ctx ? tenant_ctx.tenant_id : "default"

        case path
        when "/v1/tables"
          unless method == "GET"
            write_json_error(res, HTTP::Status::METHOD_NOT_ALLOWED, "Method Not Allowed")
            return
          end
          handle_tables(res)
        when "/metrics"
          unless method == "GET"
            write_json_error(res, HTTP::Status::METHOD_NOT_ALLOWED, "Method Not Allowed")
            return
          end
          handle_metrics(res)
        when "/v1/sql"
          unless method == "POST"
            write_json_error(res, HTTP::Status::METHOD_NOT_ALLOWED, "Method Not Allowed")
            return
          end
          handle_sql(req, res, tenant_id)
        when "/v1/stream"
          unless method == "GET"
            write_json_error(res, HTTP::Status::METHOD_NOT_ALLOWED, "Method Not Allowed")
            return
          end
          handle_sse_stream(req, res, tenant_id)
        when "/v1/ws"
          unless method == "GET"
            write_json_error(res, HTTP::Status::METHOD_NOT_ALLOWED, "Method Not Allowed")
            return
          end
          handle_ws_upgrade(context)
        when "/api/v1/write"
          unless method == "POST"
            write_json_error(res, HTTP::Status::METHOD_NOT_ALLOWED, "Method Not Allowed")
            return
          end
          handle_prom_remote_write(req, res, tenant_id)
        else
          if path.starts_with?("/api/v1/")
            handle_promql_api(req, res, tenant_id)
          else
            write_json_error(res, HTTP::Status::NOT_FOUND, "Not Found")
          end
        end
      end

      # Verifies legacy static bearer token authentication using constant-time comparison.
      private def authorized_legacy?(req : HTTP::Request) : Bool
        expected = @auth_token
        return true unless expected

        header = req.headers["Authorization"]?
        return false unless header

        prefix = "Bearer "
        return false unless header.starts_with?(prefix)
        provided = header[prefix.bytesize..]
        return false unless provided.bytesize == expected.bytesize

        Crypto::Subtle.constant_time_compare(provided.to_slice, expected.to_slice)
      end

      # Handles `GET /v1/tables` by listing all registered catalogs, schemas, tables, and columns.
      private def handle_tables(res : HTTP::Server::Response) : Nil
        entries = [] of {String, String, String, TableProvider}
        @session.each_catalog do |cat_name, cat|
          cat.schema_names.each do |sch_name|
            sch = cat.schema?(sch_name)
            next unless sch
            sch.table_names.each do |tbl_name|
              tbl = sch.table?(tbl_name)
              next unless tbl
              entries << {cat_name, sch_name, tbl_name, tbl}
            end
          end
        end
        entries.sort_by! { |e| {e[0], e[1], e[2]} }

        res.status = HTTP::Status::OK
        res.content_type = "application/json"
        JSON.build(res) do |json|
          json.object do
            json.field "tables" do
              json.array do
                entries.each do |(cat_name, sch_name, tbl_name, tbl)|
                  json.object do
                    json.field "catalog", cat_name
                    json.field "schema", sch_name
                    json.field "name", tbl_name
                    json.field "boundedness", tbl.boundedness.to_s
                    json.field "columns" do
                      write_schema_json(json, tbl.schema)
                    end
                  end
                end
              end
            end
          end
        end
      end

      # Handles `GET /metrics` by rendering Prometheus exposition text from query and usage metrics.
      private def handle_metrics(res : HTTP::Server::Response) : Nil
        res.status = HTTP::Status::OK
        res.content_type = "text/plain; version=0.0.4"
        body = Otel::PrometheusExporter.render(@registry, @session.memory_pool)
        if meter = @usage_meter
          body += meter.to_prometheus
        end
        res.print(body)
      end

      # Handles `POST /v1/sql`, streaming query results in JSON, NDJSON, CSV, or Arrow IPC format.
      private def handle_sql(req : HTTP::Request, res : HTTP::Server::Response, tenant_id : String) : Nil
        raw_bytes = begin
          read_bounded_body(req)
        rescue ex : Otel::PayloadTooLargeError
          write_json_error(res, HTTP::Status::PAYLOAD_TOO_LARGE, ex.message || "Request body too large")
          return
        end
        raw_body = String.new(raw_bytes)

        sql : String? = nil
        body_format : String? = nil
        req_timeout_ms : Int64? = nil

        content_type = (req.headers["Content-Type"]? || "").split(';', 2)[0].strip.downcase
        trimmed = raw_body.strip

        if content_type == "application/json" || (content_type.empty? && trimmed.starts_with?('{'))
          begin
            parsed = JSON.parse(raw_body)
            unless obj = parsed.as_h?
              write_json_error(res, HTTP::Status::BAD_REQUEST, "JSON request body must be an object")
              return
            end
            sql_any = obj["sql"]?
            sql = sql_any ? sql_any.as_s? : nil
            if fmt_any = obj["format"]?
              body_format = fmt_any.as_s?
            end
            if to_any = obj["timeout_ms"]?
              req_timeout_ms = to_any.as_i64?
            end
          rescue ex : JSON::ParseException
            if content_type == "application/json"
              write_json_error(res, HTTP::Status::BAD_REQUEST, "Invalid JSON body: #{ex.message}")
              return
            else
              sql = raw_body
            end
          end
        else
          sql = raw_body
        end

        query = sql.try(&.strip)
        if query.nil? || query.empty?
          write_json_error(res, HTTP::Status::BAD_REQUEST, "Missing SQL query")
          return
        end

        format = resolve_output_format(body_format, req.query_params["format"]?, req.headers["Accept"]?)
        unless format
          requested = body_format || req.query_params["format"]? || req.headers["Accept"]? || ""
          write_json_error(res, HTTP::Status::BAD_REQUEST, "Unsupported output format: #{requested}")
          return
        end

        if qs_to = req.query_params["timeout_ms"]?.try(&.to_i64?)
          req_timeout_ms ||= qs_to
        end
        effective_timeout = resolve_timeout(req_timeout_ms)
        cancellation = CancellationToken.new(effective_timeout)

        # Acquire query concurrency slot if QuotaEnforcer is configured
        permit : Security::QueryPermit? = nil
        if qe = @quota_enforcer
          begin
            permit = qe.acquire_query_slot!(tenant_id)
          rescue ex : Security::QuotaExceededError
            res.headers["Retry-After"] = ex.retry_after_seconds.to_s
            write_json_error(res, HTTP::Status::TOO_MANY_REQUESTS, ex.message || "Too Many Requests")
            return
          end
        end

        seq = @query_seq.add(1_i64) + 1_i64
        query_id = "http-q-#{seq}"
        started_at_ns = Time.utc.to_unix_ns.to_i64
        t0 = Time.instant
        instrumented : Metrics::InstrumentedExec? = nil
        headers_sent = false
        stream : RecordBatchStream? = nil

        begin
          # Plan & build physical execution plan BEFORE sending 200 OK headers
          logical = @session.sql(query)
          phys = @session.create_physical_plan(logical)
          if phys.output_partitions > 1
            phys = Physical::CoalescePartitionsExec.new(phys)
          end
          inst = Metrics::InstrumentedExec.wrap(phys)
          instrumented = inst

          quota_cfg = @quota_enforcer.try(&.quota_for(tenant_id))
          scan_limit = (quota_cfg && quota_cfg.max_query_scan_bytes > 0_i64) ? quota_cfg.max_query_scan_bytes : nil
          mem_limit = (quota_cfg && quota_cfg.max_query_memory_bytes > 0_i64) ? quota_cfg.max_query_memory_bytes : nil

          ctx = TaskContext.new(
            @session.runtime_env,
            cancellation,
            max_groups: @session.config.max_groups,
            query_timeout: effective_timeout || @session.config.query_timeout,
            disk_manager: @session.runtime_env.disk_manager,
            spill_memory_budget: @session.config.spill_memory_budget || @session.runtime_env.spill_memory_budget,
            scan_bytes_limit: scan_limit,
            memory_limit_bytes: mem_limit,
          )
          raw_stream = inst.execute(0, ctx)
          stream = raw_stream
          schema = raw_stream.schema

          # Peek the first batch before committing 200 OK headers so execution
          # errors, ScanLimitError, MemoryLimitError, and QuotaExceededError return
          # proper HTTP error status codes (e.g. 429) instead of truncated 200 bodies.
          first_batch = pull_first_batch(raw_stream)
          exec_stream = PrefetchedStream.new(first_batch, raw_stream)
          stream = exec_stream
          if fb = first_batch
            cancellation.check!
            enforce_query_budgets!(tenant_id, ctx, estimate_batch_bytes(fb))
          else
            enforce_query_budgets!(tenant_id, ctx, ctx.scanned_bytes)
          end

          # Stream response directly chunk-by-chunk to `res` without buffering full results!
          output_rows = 0_i64
          scanned_bytes = 0_i64

          case format
          when OutputFormat::Ndjson
            res.status = HTTP::Status::OK
            res.content_type = "application/x-ndjson"
            headers_sent = true
            exec_stream.each_batch do |batch|
              begin
                cancellation.check!
                batch_bytes = estimate_batch_bytes(batch)
                scanned_bytes += batch_bytes
                enforce_query_budgets!(tenant_id, ctx, scanned_bytes)
                output_rows += batch.row_count.to_i64
                Connectors::NdjsonCodec.write_batch(res, batch)
                res.flush
              ensure
                batch.release
              end
            end
          when OutputFormat::Csv
            res.status = HTTP::Status::OK
            res.content_type = "text/csv"
            headers_sent = true
            output_rows = IOFormat::CsvWriter.write_stream(exec_stream, res)
            enforce_query_budgets!(tenant_id, ctx, ctx.scanned_bytes)
            res.flush
          when OutputFormat::ArrowStream
            res.status = HTTP::Status::OK
            res.content_type = "application/vnd.apache.arrow.stream"
            headers_sent = true
            writer = Arrow::IPC::StreamWriter.new(res, schema, ctx.memory_pool)
            writer.write_schema(schema)
            res.flush
            exec_stream.each_batch do |batch|
              begin
                cancellation.check!
                batch_bytes = estimate_batch_bytes(batch)
                scanned_bytes += batch_bytes
                enforce_query_budgets!(tenant_id, ctx, scanned_bytes)
                output_rows += batch.row_count.to_i64
                writer.write_batch(batch)
                res.flush
              ensure
                batch.release
              end
            end
            writer.finish
            res.flush
          when OutputFormat::Json
            res.status = HTTP::Status::OK
            res.content_type = "application/json"
            headers_sent = true
            res << %({"schema":)
            JSON.build(res) { |json| write_schema_json(json, schema) }
            res << %(,"rows":[)
            first_row = true
            exec_stream.each_batch do |batch|
              begin
                cancellation.check!
                batch_bytes = estimate_batch_bytes(batch)
                scanned_bytes += batch_bytes
                enforce_query_budgets!(tenant_id, ctx, scanned_bytes)
                rc = batch.row_count
                if rc > 0
                  output_rows += rc.to_i64
                  first_row = write_json_array_batch(res, batch, first_row)
                end
              ensure
                batch.release
              end
            end
            res << %(],"row_count":) << output_rows << '}'
            res.flush
          end

          effective_scanned = Math.max(ctx.scanned_bytes, scanned_bytes)
          enforce_query_budgets!(tenant_id, ctx, effective_scanned)

          duration_ns = Metrics.elapsed_ns(t0)
          snapshots = inst.collect_snapshots
          peak_mem = snapshots.max_of?(&.peak_memory_bytes) || (ctx.memory_limit_bytes ? ctx.memory_pool.used_bytes : 0_i64)
          @registry.record(
            Metrics::QueryRecord.new(
              query_id: query_id,
              sql: query,
              state: cancellation.cancelled? ? "cancelled" : "completed",
              started_at_ns: started_at_ns,
              duration_ns: duration_ns,
              output_rows: output_rows,
              peak_memory_bytes: peak_mem,
              plan_summary: inst.explain_analyze,
            ),
            snapshots,
          )
          @usage_meter.try(&.record_query(tenant_id, queried_bytes: effective_scanned))
        rescue ex : QueryTimeoutError
          record_failed_query(query_id, query, started_at_ns, t0, instrumented)
          unless headers_sent
            write_json_error(res, HTTP::Status::REQUEST_TIMEOUT, ex.message || "Query timed out")
          end
        rescue ex : Security::QuotaExceededError
          record_failed_query(query_id, query, started_at_ns, t0, instrumented)
          unless headers_sent
            res.headers["Retry-After"] = ex.retry_after_seconds.to_s
            write_json_error(res, HTTP::Status::TOO_MANY_REQUESTS, ex.message || "Quota exceeded")
          end
        rescue ex : ScanLimitError | MemoryLimitError
          record_failed_query(query_id, query, started_at_ns, t0, instrumented)
          unless headers_sent
            if @quota_enforcer
              res.headers["Retry-After"] = "5"
              write_json_error(res, HTTP::Status::TOO_MANY_REQUESTS, ex.message || "Query budget exceeded")
            else
              write_json_error(res, HTTP::Status::BAD_REQUEST, ex.message || ex.class.name)
            end
          end
        rescue ex : QueryFlow::Error | SqlParser::Error | Arrow::Error | ArgumentError | KeyError
          record_failed_query(query_id, query, started_at_ns, t0, instrumented)
          unless headers_sent
            write_json_error(res, HTTP::Status::BAD_REQUEST, ex.message || ex.class.name)
          end
        ensure
          stream.try(&.close)
          permit.try(&.release)
        end
      end

      # Handles `GET /v1/stream`, streaming live query rows and watermarks over Server-Sent Events.
      private def handle_sse_stream(req : HTTP::Request, res : HTTP::Server::Response, tenant_id : String) : Nil
        sql = req.query_params["sql"]?.try(&.strip)
        if sql.nil? || sql.empty?
          write_json_error(res, HTTP::Status::BAD_REQUEST, "Missing sql query parameter")
          return
        end

        # Last-Event-ID cursor resume (header or query param)
        last_event_id = (req.headers["Last-Event-ID"]? || req.query_params["last_event_id"]?).try(&.strip.to_i64?) || 0_i64

        effective_timeout = resolve_timeout(req.query_params["timeout_ms"]?.try(&.to_i64?))
        cancellation = CancellationToken.new(effective_timeout)
        stream = begin
          logical = @session.sql(sql)
          @session.execute_stream(logical, cancellation)
        rescue ex : QueryFlow::Error | SqlParser::Error | Arrow::Error | ArgumentError | KeyError
          write_json_error(res, HTTP::Status::BAD_REQUEST, ex.message || ex.class.name)
          return
        end

        active = register_active_stream(cancellation, stream)

        res.status = HTTP::Status::OK
        res.content_type = "text/event-stream"
        res.headers["Cache-Control"] = "no-cache"
        res.headers["Connection"] = "keep-alive"
        res.headers["X-Accel-Buffering"] = "no"

        write_mutex = Sync::Mutex.new
        keepalive_stop = Channel(Nil).new(1)
        event_seq = 0_i64

        # Spawn periodic `: keepalive` comment fiber on runtime_env execution context
        if @sse_keepalive_interval > Time::Span.zero
          @session.runtime_env.spawn_work do
            loop do
              select
              when keepalive_stop.receive?
                break
              when timeout(@sse_keepalive_interval)
                break if cancellation.cancelled?
                begin
                  write_mutex.synchronize do
                    res << ": keepalive\n\n"
                    res.flush
                  end
                rescue IO::Error | Socket::Error
                  cancellation.cancel
                  break
                end
              end
            end
          end
        end

        begin
          write_mutex.synchronize { res.flush }

          stream.each_message do |msg|
            break if cancellation.cancelled?

            case msg
            when Arrow::RecordBatch
              begin
                write_mutex.synchronize do
                  event_seq = write_sse_batch(res, msg, event_seq, last_event_id)
                  res.flush
                end
              ensure
                msg.release
              end
            when Watermark
              unless msg.max?
                write_mutex.synchronize do
                  res << "event: watermark\ndata: {\"timestamp_ns\":" << msg.timestamp << "}\n\n"
                  res.flush
                end
              end
            end
          end

          unless cancellation.cancelled?
            write_mutex.synchronize do
              res << "event: done\ndata: {}\n\n"
              res.flush
            end
          end
          @usage_meter.try(&.record_query(tenant_id))
        rescue IO::Error | Socket::Error
          cancellation.cancel
        rescue ex : QueryFlow::Error | SqlParser::Error | Arrow::Error | ArgumentError
          unless cancellation.cancelled?
            begin
              write_mutex.synchronize do
                res << "event: error\ndata: "
                JSON.build(res) do |json|
                  json.object { json.field "error", ex.message || ex.class.name }
                end
                res << "\n\n"
                res.flush
              end
            rescue IO::Error | Socket::Error
            end
          end
        ensure
          keepalive_stop.close
          cancellation.cancel
          stream.close
          unregister_active_stream(active)
        end
      end

      # Validates the `sql` parameter and WebSocket upgrade headers before dispatching to `@ws_handler`.
      private def handle_ws_upgrade(context : HTTP::Server::Context) : Nil
        req = context.request
        res = context.response

        sql = req.query_params["sql"]?.try(&.strip)
        if sql.nil? || sql.empty?
          write_json_error(res, HTTP::Status::BAD_REQUEST, "Missing sql query parameter")
          return
        end

        upgrade = req.headers["Upgrade"]?
        unless upgrade && upgrade.compare("websocket", case_insensitive: true) == 0 &&
               req.headers.includes_word?("Connection", "Upgrade")
          write_json_error(res, HTTP::Status::UPGRADE_REQUIRED, "WebSocket upgrade required")
          return
        end

        if handler = @ws_handler
          handler.call(context)
        else
          write_json_error(res, HTTP::Status::INTERNAL_SERVER_ERROR, "WebSocket handler not initialized")
        end
      end

      # Runs an upgraded WebSocket session streaming query changelog events, watermarks, and pings.
      private def handle_ws_session(ws : HTTP::WebSocket, context : HTTP::Server::Context) : Nil
        sql = context.request.query_params["sql"]?.try(&.strip) || ""
        effective_timeout = resolve_timeout(context.request.query_params["timeout_ms"]?.try(&.to_i64?))
        cancellation = CancellationToken.new(effective_timeout)
        closed = Atomic(Bool).new(false)
        ping_stop = Channel(Nil).new(1)

        stream = begin
          logical = @session.sql(sql)
          @session.execute_stream(logical, cancellation)
        rescue ex : QueryFlow::Error | SqlParser::Error | Arrow::Error | ArgumentError | KeyError
          begin
            ws.send({"event" => "error", "error" => ex.message || ex.class.name}.to_json)
            ws.close(HTTP::WebSocket::CloseCode::NormalClosure, "query error")
          rescue IO::Error | Socket::Error
          end
          return
        end

        active = register_active_stream(cancellation, stream)

        # Respond to client pings with pong
        ws.on_ping do |payload|
          unless closed.get
            begin
              ws.pong(payload)
            rescue IO::Error | Socket::Error
            end
          end
        end

        ws.on_close do
          closed.set(true)
          ping_stop.close rescue nil
          cancellation.cancel
          stream.close
        end

        # Periodic server-to-client WebSocket ping heartbeat
        if @ws_ping_interval > Time::Span.zero
          @session.runtime_env.spawn_work do
            loop do
              select
              when ping_stop.receive?
                break
              when timeout(@ws_ping_interval)
                break if closed.get || cancellation.cancelled?
                begin
                  ws.ping("keepalive")
                rescue IO::Error | Socket::Error
                  closed.set(true)
                  cancellation.cancel
                  break
                end
              end
            end
          end
        end

        @session.runtime_env.spawn_work do
          begin
            stream.each_message do |msg|
              break if closed.get || cancellation.cancelled?

              case msg
              when Arrow::RecordBatch
                begin
                  send_ws_batch(ws, msg, closed, cancellation)
                ensure
                  msg.release
                end
              when Watermark
                unless msg.max? || closed.get || cancellation.cancelled?
                  ws.send(%({"event":"watermark","timestamp_ns":#{msg.timestamp}}))
                end
              end
            end

            unless closed.get || cancellation.cancelled?
              ws.send(%({"event":"done"}))
              closed.set(true)
              ws.close(HTTP::WebSocket::CloseCode::NormalClosure, "done")
            end
          rescue IO::Error | Socket::Error
            closed.set(true)
            cancellation.cancel
          rescue ex : QueryFlow::Error | SqlParser::Error | Arrow::Error | ArgumentError
            unless closed.get
              begin
                ws.send({"event" => "error", "error" => ex.message || ex.class.name}.to_json)
                closed.set(true)
                ws.close(HTTP::WebSocket::CloseCode::InternalServerError, "query error")
              rescue IO::Error | Socket::Error
              end
            end
          ensure
            closed.set(true)
            ping_stop.close rescue nil
            cancellation.cancel
            stream.close
            unregister_active_stream(active)
          end
        end
      end

      # Handles Prometheus/Grafana `/api/v1/*` PromQL queries with tenant quota enforcement.
      private def handle_promql_api(req : HTTP::Request, res : HTTP::Server::Response, tenant_id : String) : Nil
        permit : Security::QueryPermit? = nil
        if qe = @quota_enforcer
          begin
            permit = qe.acquire_query_slot!(tenant_id)
          rescue ex : Security::QuotaExceededError
            res.headers["Retry-After"] = ex.retry_after_seconds.to_s
            write_json_error(res, HTTP::Status::TOO_MANY_REQUESTS, ex.message || "Too Many Requests")
            return
          end
        end

        begin
          cancellation = CancellationToken.new(@query_timeout)
          prom_tenant = @auth_provider ? tenant_id : req.headers["X-Scope-OrgID"]?.try(&.strip).presence
          handled = @promql_handler.handle?(
            req,
            res,
            tenant_id: prom_tenant,
            cancellation: cancellation,
          )
          if handled
            @usage_meter.try(&.record_query(tenant_id))
          else
            write_json_error(res, HTTP::Status::NOT_FOUND, "Not Found")
          end
        ensure
          permit.try(&.release)
        end
      end

      # Handles `POST /api/v1/write` Prometheus Remote-Write ingestion into `@otel_hub`.
      private def handle_prom_remote_write(req : HTTP::Request, res : HTTP::Server::Response, tenant_id : String) : Nil
        hub = @otel_hub
        unless hub
          write_json_error(res, HTTP::Status::SERVICE_UNAVAILABLE, "Prometheus Remote-Write hub not configured")
          return
        end

        raw_bytes = begin
          read_bounded_body(req)
        rescue ex : Otel::PayloadTooLargeError
          write_json_error(res, HTTP::Status::PAYLOAD_TOO_LARGE, ex.message || "Payload too large")
          return
        end

        if qe = @quota_enforcer
          begin
            qe.check_ingest!(tenant_id, bytes: raw_bytes.size.to_i64)
          rescue ex : Security::QuotaExceededError
            res.headers["Retry-After"] = ex.retry_after_seconds.to_s
            write_json_error(res, HTTP::Status::TOO_MANY_REQUESTS, ex.message || "Quota exceeded")
            return
          end
        end

        enc = (req.headers["Content-Encoding"]? || "snappy").strip.downcase
        compressed = (enc == "snappy" || enc.empty?)

        begin
          points = Otel::RemoteWriteCodec.decode(
            raw_bytes,
            tenant_id: tenant_id,
            compressed: compressed,
            max_decompressed_bytes: @max_decompressed_bytes,
          )
          if (qe = @quota_enforcer) && !points.empty?
            qe.check_ingest!(tenant_id, events: points.size.to_i64)
          end
          hub.push_metrics(points)
          @usage_meter.try(&.record_ingest(tenant_id, bytes: raw_bytes.size.to_i64, datapoints: points.size.to_i64))
          res.status = HTTP::Status::NO_CONTENT
        rescue ex : Otel::PayloadTooLargeError
          write_json_error(res, HTTP::Status::PAYLOAD_TOO_LARGE, ex.message || "Payload too large")
        rescue ex : Security::QuotaExceededError
          res.headers["Retry-After"] = ex.retry_after_seconds.to_s
          write_json_error(res, HTTP::Status::TOO_MANY_REQUESTS, ex.message || "Quota exceeded")
        rescue ex : QueryFlow::Error | Arrow::Error
          write_json_error(res, HTTP::Status::BAD_REQUEST, "Invalid Remote-Write payload: #{ex.message}")
        end
      end

      # Reads the request body up to `@max_body_bytes`, raising `Otel::PayloadTooLargeError` if exceeded.
      private def read_bounded_body(req : HTTP::Request) : Bytes
        if cl = req.content_length
          if @max_body_bytes > 0 && cl > @max_body_bytes
            raise Otel::PayloadTooLargeError.new("Content-Length #{cl} exceeds limit #{@max_body_bytes}", @max_body_bytes)
          end
        end
        if io = req.body
          Otel::Compression.read_bounded(io, @max_body_bytes)
        else
          Bytes.empty
        end
      end

      # Resolves the effective query timeout from a per-request millisecond override or server default.
      private def resolve_timeout(req_timeout_ms : Int64?) : Time::Span?
        if ms = req_timeout_ms
          return ms.milliseconds if ms > 0
        end
        @query_timeout
      end

      # Enforces per-query memory limits and tenant scan/memory quotas during execution.
      private def enforce_query_budgets!(
        tenant_id : String,
        ctx : TaskContext,
        streamed_bytes : Int64 = 0_i64,
      ) : Nil
        ctx.check_memory_limit!
        if qe = @quota_enforcer
          effective_scan = Math.max(ctx.scanned_bytes, streamed_bytes)
          query_mem = ctx.memory_limit_bytes ? ctx.memory_pool.used_bytes : 0_i64
          qe.check_query_scan_bytes!(tenant_id, effective_scan)
          qe.check_query_memory!(tenant_id, query_mem)
        end
      end

      # Advances `stream` past non-data messages to fetch the first `Arrow::RecordBatch`, or `nil` on EOF.
      private def pull_first_batch(stream : RecordBatchStream) : Arrow::RecordBatch?
        loop do
          msg = stream.next_message
          case msg
          when Arrow::RecordBatch
            return msg
          when EndOfStream
            return nil
          when StreamError
            raise msg.exception
          else
            # Skip Watermark / CheckpointBarrier
          end
        end
      end

      # Estimates the byte size of `batch` for scan-byte quota accounting.
      private def estimate_batch_bytes(batch : Arrow::RecordBatch) : Int64
        batch.row_count.to_i64 * Math.max(batch.schema.size, 1).to_i64 * 8_i64
      end

      # Records a failed query execution and any collected operator snapshots into `@registry`.
      private def record_failed_query(
        query_id : String,
        sql : String,
        started_at_ns : Int64,
        t0 : Time::Instant,
        instrumented : Metrics::InstrumentedExec?,
      ) : Nil
        duration_ns = Metrics.elapsed_ns(t0)
        snapshots = instrumented ? instrumented.collect_snapshots : [] of Metrics::MetricsSnapshot
        peak_mem = snapshots.max_of?(&.peak_memory_bytes) || 0_i64
        explain_text = instrumented ? instrumented.explain_analyze : ""
        @registry.record(
          Metrics::QueryRecord.new(
            query_id: query_id,
            sql: sql,
            state: "failed",
            started_at_ns: started_at_ns,
            duration_ns: duration_ns,
            output_rows: 0_i64,
            peak_memory_bytes: peak_mem,
            plan_summary: explain_text,
          ),
          snapshots,
        )
      end

      # Registers an active streaming query so `#stop` can cancel and await its cleanup.
      private def register_active_stream(
        cancellation : CancellationToken,
        stream : RecordBatchStream,
      ) : ActiveStream
        active = ActiveStream.new(cancellation, stream)
        @active_mutex.synchronize { @active_streams << active }
        active
      end

      # Removes `active` from the active streams list and marks it done.
      private def unregister_active_stream(active : ActiveStream) : Nil
        @active_mutex.synchronize { @active_streams.delete(active) }
        active.mark_done
      end

      # Determines the `OutputFormat` from explicit body/query parameters or the HTTP `Accept` header.
      private def resolve_output_format(
        body_format : String?,
        query_format : String?,
        accept_header : String?,
      ) : OutputFormat?
        explicit = body_format.try(&.strip)
        explicit = nil if explicit && explicit.empty?

        if explicit.nil?
          qf = query_format.try(&.strip)
          explicit = qf unless qf.nil? || qf.empty?
        end

        if explicit
          return parse_format_token(explicit)
        end

        if accept = accept_header
          accept.split(',') do |part|
            media = part.split(';', 2)[0].strip.downcase
            next if media.empty? || media == "*/*" || media == "application/*" || media == "text/*"
            if fmt = parse_format_token(media)
              return fmt
            end
          end
        end

        OutputFormat::Json
      end

      # Parses a format name or MIME type string into an `OutputFormat`, or `nil` if unsupported.
      private def parse_format_token(raw : String) : OutputFormat?
        case raw.strip.downcase
        when "json", "application/json"
          OutputFormat::Json
        when "ndjson", "jsonl", "application/x-ndjson", "application/ndjson"
          OutputFormat::Ndjson
        when "csv", "text/csv"
          OutputFormat::Csv
        when "arrow", "arrow-stream", "application/vnd.apache.arrow.stream"
          OutputFormat::ArrowStream
        else
          nil
        end
      end

      # Writes a JSON `{"error": ...}` error response with the given HTTP `status`.
      private def write_json_error(
        res : HTTP::Server::Response,
        status : HTTP::Status,
        message : String,
      ) : Nil
        res.status = status
        res.content_type = "application/json"
        JSON.build(res) do |json|
          json.object do
            json.field "error", message
          end
        end
      end

      # Serializes an `Arrow::Schema` as a JSON array of field descriptors.
      private def write_schema_json(json : JSON::Builder, schema : Arrow::Schema) : Nil
        json.array do
          schema.fields.each do |field|
            json.object do
              json.field "name", field.name
              json.field "type", field.data_type.to_s
              json.field "nullable", field.nullable?
            end
          end
        end
      end

      # Writes all logical rows of `batch` as SSE `id:`/`data:` frames, skipping events up to `last_event_id`.
      private def write_sse_batch(
        io : IO,
        batch : Arrow::RecordBatch,
        event_seq : Int64,
        last_event_id : Int64,
      ) : Int64
        seq = event_seq
        each_logical_row(batch) do |r|
          seq += 1_i64
          next if seq <= last_event_id
          io << "id: " << seq << "\ndata: "
          write_changelog_event_json(io, batch, r)
          io << "\n\n"
        end
        seq
      end

      # Sends each logical row of `batch` as a JSON changelog frame over `ws`.
      private def send_ws_batch(
        ws : HTTP::WebSocket,
        batch : Arrow::RecordBatch,
        closed : Atomic(Bool),
        cancellation : CancellationToken,
      ) : Nil
        each_logical_row(batch) do |r|
          break if closed.get || cancellation.cancelled?
          payload = String.build { |io| write_changelog_event_json(io, batch, r) }
          ws.send(payload)
        end
      end

      # Serializes a single changelog row (`{"op": ..., "row": ...}`) to `io`.
      private def write_changelog_event_json(
        io : IO,
        batch : Arrow::RecordBatch,
        r : Int32,
      ) : Nil
        op_tag = if ops = batch.ops
                   ChangelogOp.from_value(ops.raw_value(r)).tag
                 else
                   ChangelogOp::Insert.tag
                 end

        JSON.build(io) do |json|
          json.object do
            json.field "op", op_tag
            json.field "row" do
              write_row_object(json, batch, r)
            end
          end
        end
      end

      # Yields each logical physical row index in `batch`, honoring any active selection vector.
      private def each_logical_row(batch : Arrow::RecordBatch, & : Int32 ->) : Nil
        if sel = batch.selection
          sel_ptr = sel.indices_ptr
          sel.length.times do |k|
            yield sel_ptr[k].to_i32
          end
        else
          batch.physical_row_count.times do |r|
            yield r
          end
        end
      end

      # Fast chunked JSON array batch serializer for `OutputFormat::Json` avoiding
      # per-cell `JSON::Builder` state checks and `Utf8ViewArray` `String` allocations.
      private def write_json_array_batch(
        io : IO,
        batch : Arrow::RecordBatch,
        first_row : Bool,
      ) : Bool
        # Check if all columns are scalar/fast-path types; if any nested type exists,
        # stream via JSON::Builder cleanly for that batch.
        all_fast = true
        batch.columns.each do |raw_col|
          c = raw_col
          while c.is_a?(Arrow::ConstantArray)
            c = c.value
          end
          case c
          when Arrow::Int8Array, Arrow::Int16Array, Arrow::Int32Array, Arrow::Int64Array,
               Arrow::UInt8Array, Arrow::UInt16Array, Arrow::UInt32Array, Arrow::UInt64Array,
               Arrow::Float32Array, Arrow::Float64Array, Arrow::BooleanArray, Arrow::Utf8ViewArray
            # fast path supported
          else
            all_fast = false
            break
          end
        end

        unless all_fast
          is_first = first_row
          each_logical_row(batch) do |r|
            io << ',' unless is_first
            is_first = false
            JSON.build(io) { |json| write_row_object(json, batch, r) }
          end
          return is_first
        end

        buf = IO::Memory.new(65_536)
        is_first = first_row
        fields = batch.schema.fields
        cols = batch.columns
        prefixes = Array(Bytes).new(cols.size) do |idx|
          pio = IO::Memory.new(fields[idx].name.bytesize + 6)
          pio.write_byte((idx == 0 ? '{' : ',').ord.to_u8)
          JSON.build(pio) { |j| j.string(fields[idx].name) }
          pio.write_byte(':'.ord.to_u8)
          pio.to_slice
        end

        each_logical_row(batch) do |r|
          buf.write_byte(','.ord.to_u8) unless is_first
          is_first = false
          if cols.empty?
            buf << "{}"
          else
            cols.each_with_index do |raw_col, c_idx|
              buf.write(prefixes[c_idx])
              col = raw_col
              row = r
              while col.is_a?(Arrow::ConstantArray)
                col = col.value
                row = 0
              end
              if col.null?(row)
                buf << "null"
              else
                case col
                when Arrow::Int8Array   then buf << col.values_ptr[row]
                when Arrow::Int16Array  then buf << col.values_ptr[row]
                when Arrow::Int32Array  then buf << col.values_ptr[row]
                when Arrow::Int64Array  then buf << col.values_ptr[row]
                when Arrow::UInt8Array  then buf << col.values_ptr[row]
                when Arrow::UInt16Array then buf << col.values_ptr[row]
                when Arrow::UInt32Array then buf << col.values_ptr[row]
                when Arrow::UInt64Array then buf << col.values_ptr[row]
                when Arrow::Float32Array
                  v = col.values_ptr[row]
                  v.finite? ? (buf << v) : (buf << "null")
                when Arrow::Float64Array
                  v = col.values_ptr[row]
                  v.finite? ? (buf << v) : (buf << "null")
                when Arrow::BooleanArray
                  buf << (col.raw_value(row) ? "true" : "false")
                when Arrow::Utf8ViewArray
                  write_escaped_json_bytes(buf, col.raw_bytes(row))
                end
              end
            end
            buf.write_byte('}'.ord.to_u8)
          end
          if buf.pos >= 56_000
            io.write(buf.to_slice)
            buf.clear
          end
        end
        io.write(buf.to_slice) if buf.pos > 0
        is_first
      end

      # Writes `bytes` as a JSON-escaped quoted string directly into `buf`.
      @[AlwaysInline]
      private def write_escaped_json_bytes(buf : IO::Memory, bytes : Bytes) : Nil
        buf.write_byte('"'.ord.to_u8)
        ptr = bytes.to_unsafe
        len = bytes.size
        start = 0
        i = 0
        while i < len
          b = ptr[i]
          if b < 0x20_u8 || b == '"'.ord.to_u8 || b == '\\'.ord.to_u8
            buf.write(Slice.new(ptr + start, i - start)) if i > start
            case b
            when '"'.ord.to_u8  then buf << %(\\")
            when '\\'.ord.to_u8 then buf << %(\\\\)
            when '\b'.ord.to_u8 then buf << %(\\b)
            when '\f'.ord.to_u8 then buf << %(\\f)
            when '\n'.ord.to_u8 then buf << %(\\n)
            when '\r'.ord.to_u8 then buf << %(\\r)
            when '\t'.ord.to_u8 then buf << %(\\t)
            else
              buf << "\\u00"
              hi = b >> 4
              lo = b & 0x0F_u8
              buf.write_byte((hi < 10 ? ('0'.ord.to_u8 + hi) : ('a'.ord.to_u8 + hi - 10)))
              buf.write_byte((lo < 10 ? ('0'.ord.to_u8 + lo) : ('a'.ord.to_u8 + lo - 10)))
            end
            start = i + 1
          end
          i += 1
        end
        buf.write(Slice.new(ptr + start, len - start)) if start < len
        buf.write_byte('"'.ord.to_u8)
      end

      # Serializes a single row `r` of `batch` as a JSON object using `json`.
      private def write_row_object(
        json : JSON::Builder,
        batch : Arrow::RecordBatch,
        r : Int32,
      ) : Nil
        json.object do
          batch.schema.fields.each_with_index do |field, c_idx|
            json.field(field.name) do
              write_column_value(json, batch[c_idx], r)
            end
          end
        end
      end

      # Serializes the cell value at row `r` of `col` into `json`, supporting nested Arrow types.
      private def write_column_value(
        json : JSON::Builder,
        col : Arrow::ColumnArray,
        r : Int32,
      ) : Nil
        if col.null?(r)
          json.null
          return
        end

        case col
        when Arrow::Int8Array   then json.number(col.raw_value(r))
        when Arrow::Int16Array  then json.number(col.raw_value(r))
        when Arrow::Int32Array  then json.number(col.raw_value(r))
        when Arrow::Int64Array  then json.number(col.raw_value(r))
        when Arrow::UInt8Array  then json.number(col.raw_value(r))
        when Arrow::UInt16Array then json.number(col.raw_value(r))
        when Arrow::UInt32Array then json.number(col.raw_value(r))
        when Arrow::UInt64Array then json.number(col.raw_value(r))
        when Arrow::Float32Array
          v = col.raw_value(r)
          v.finite? ? json.number(v) : json.null
        when Arrow::Float64Array
          v = col.raw_value(r)
          v.finite? ? json.number(v) : json.null
        when Arrow::BooleanArray
          json.bool(col.raw_value(r))
        when Arrow::Utf8ViewArray
          json.string(String.new(col.raw_bytes(r)))
        when Arrow::ConstantArray
          write_column_value(json, col.value, 0)
        when Arrow::ListArray
          s, e = col.value_range(r)
          json.array do
            (s...e).each do |idx|
              write_column_value(json, col.values, idx)
            end
          end
        when Arrow::StructArray
          json.object do
            col.field_names.each_with_index do |fname, i|
              json.field(fname) do
                write_column_value(json, col.children[i], r)
              end
            end
          end
        when Arrow::DictionaryArray
          write_column_value(json, col.values, col.key_at(r))
        else
          raise UnsupportedError.new("HttpApi cannot serialize column type #{col.class}")
        end
      end
    end
  end
end
