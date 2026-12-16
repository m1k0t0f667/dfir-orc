-- Every request of the web server access logs, for the HTTP investigation
-- view (ADR 0028). Filled by the "weblogs" engine; the timeline keeps only
-- the lines worth reading.
CREATE TABLE http_requests (
    id            bigserial PRIMARY KEY,
    collection_id bigint NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
    run_id        bigint NOT NULL REFERENCES analysis_runs(id) ON DELETE CASCADE,
    ts            timestamptz,
    tz_known      boolean NOT NULL DEFAULT true,
    server        text NOT NULL DEFAULT '',
    site          text NOT NULL DEFAULT '',
    vhost         text NOT NULL DEFAULT '',
    server_ip     text NOT NULL DEFAULT '',
    client_ip     text NOT NULL DEFAULT '',
    username      text NOT NULL DEFAULT '',
    method        text NOT NULL DEFAULT '',
    uri_stem      text NOT NULL DEFAULT '',
    uri_query     text NOT NULL DEFAULT '',
    status        integer,
    bytes_out     bigint,
    bytes_in      bigint,
    time_taken    integer,
    user_agent    text NOT NULL DEFAULT '',
    referer       text NOT NULL DEFAULT '',
    flagged       boolean NOT NULL DEFAULT false,
    file          text NOT NULL DEFAULT '',
    line          integer NOT NULL DEFAULT 0
);
CREATE INDEX http_requests_coll_ts ON http_requests(collection_id, ts);
CREATE INDEX http_requests_coll_ip ON http_requests(collection_id, client_ip, ts);
CREATE INDEX http_requests_coll_status ON http_requests(collection_id, status);
CREATE INDEX http_requests_run ON http_requests(run_id);
CREATE INDEX http_requests_coll_flagged ON http_requests(collection_id, ts) WHERE flagged;
CREATE INDEX http_requests_uri_trgm ON http_requests USING gin (uri_stem gin_trgm_ops);
