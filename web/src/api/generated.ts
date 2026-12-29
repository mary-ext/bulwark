/**
 * Bulwark API
 * 0.1.0
 * DO NOT MODIFY - This file has been generated using oazapfts.
 * See https://www.npmjs.com/package/oazapfts
 */
import * as Oazapfts from "@oazapfts/runtime";
import * as QS from "@oazapfts/runtime/query";
export const defaults: Oazapfts.Defaults<Oazapfts.CustomHeaders> = {
    headers: {},
    baseUrl: "/"
};
const oazapfts = Oazapfts.runtime(defaults);
export const servers = {};
export type ClientConfig = {
    /** whether filtering applies to this client. */
    filtering_enabled?: boolean;
    /** stable, server-assigned identifier. used as the resource key in the API. */
    id?: string;
    /** identifiers: IP addresses or CIDR ranges. */
    ids?: string[];
    /** display name. */
    name: string;
    /** tags matched by `$ctag` rules. */
    tags?: string[];
};
export type ErrorResponse = {
    /** message for the user. */
    error: string;
};
export type ClientInput = {
    /** whether filtering applies to this client. */
    filtering_enabled?: boolean;
    /** IP addresses or CIDR ranges. */
    ids?: string[];
    /** display name. */
    name: string;
    /** tags matched by `$ctag` rules. */
    tags?: string[];
};
export type OkResponse = {
    /** always `true`. */
    ok: boolean;
};
export type AuthConfig = {
    /** Argon2 password hash; absent until setup completes. */
    password_hash?: string | null;
    /** Base64url HMAC secret for session JWTs. */
    session_secret?: string | null;
    /** admin username. */
    username?: string;
};
export type CacheConfig = {
    /** whether responses are cached. */
    enabled?: boolean;
    /** clamp upper bound for TTLs (seconds); 0 means "no upper clamp". */
    max_ttl_secs?: number;
    /** clamp lower bound for TTLs (seconds). */
    min_ttl_secs?: number;
    /** maximum age past expiry for serve-stale; 0 disables it. */
    optimistic_max_age_secs?: number;
    /** maximum number of cached entries. */
    size?: number;
};
export type BlockingMode = "nx_domain" | "null_ip" | "custom_ip" | "refused" | "no_data";
export type FilterListConfig = {
    /** whether the list's rules are applied. */
    enabled?: boolean;
    /** stable id, also naming the list's file on disk. */
    id: number;
    /** when the text was last fetched, in Unix epoch milliseconds. */
    last_updated?: number | null;
    /** display name. */
    name: string;
    /** cached metadata (updated by the server; persisted for the UI). */
    rule_count?: number;
    /** remote URL to fetch; if absent the list is managed purely in the UI. */
    url?: string | null;
};
export type FilteringConfig = {
    /** TTL (seconds) for synthesized blocked responses. */
    blocked_ttl_secs?: number;
    /** how blocked queries are answered. */
    blocking_mode?: BlockingMode;
    /** a answer for blocked queries in `custom_ip` mode. */
    custom_block_ipv4?: string;
    /** AAAA answer for blocked queries in `custom_ip` mode. */
    custom_block_ipv6?: string;
    /** user-authored custom rules (one rule per line). */
    custom_rules?: string;
    /** whether filtering applies at all. */
    enabled?: boolean;
    /** filter lists. */
    lists?: FilterListConfig[];
};
export type PrivacyConfig = {
    /** omits client IPs from query logs and statistics. */
    anonymize_client_ips?: boolean;
};
export type QueryLogConfig = {
    /** whether queries are logged. */
    enabled?: boolean;
    /** persist the query log to disk so it survives restarts. when off, only the
    latest entries are kept, in memory. */
    persist?: boolean;
    /** how many days of query log to retain (independent of `stats`). older entries
    are deleted about a day's worth at a time. 0 keeps the log indefinitely. */
    retention_days?: number;
};
export type ServerConfig = {
    /** addresses to serve plain DNS on (UDP + TCP). */
    dns_bind?: string[];
    /** address to serve the web UI + API on. */
    http_bind?: string;
};
export type StatsConfig = {
    /** whether statistics are collected. */
    enabled?: boolean;
    /** persist statistics to disk so they survive restarts. */
    persist?: boolean;
    /** how many days of time-bucketed statistics history to keep (independent of
    the query-log retention). */
    retention_days?: number;
};
export type UpstreamsConfig = {
    /** Plain-DNS bootstrap servers for resolving DoT/DoH/DoQ hostnames. */
    bootstrap?: string[];
    /** upstream specs, one per line. blank and `#`-prefixed lines are ignored. */
    servers?: string;
    /** per-attempt query timeout (seconds). */
    timeout_secs?: number;
};
export type Config = {
    /** admin credentials. */
    auth?: AuthConfig;
    /** response cache. */
    cache?: CacheConfig;
    /** named clients. */
    clients?: ClientConfig[];
    /** blocking and rewriting. */
    filtering?: FilteringConfig;
    /** privacy settings. */
    privacy?: PrivacyConfig;
    /** query-log collection and retention. */
    query_log?: QueryLogConfig;
    /** listen addresses. */
    server?: ServerConfig;
    /** statistics collection and retention. */
    stats?: StatsConfig;
    /** upstream resolvers. */
    upstreams?: UpstreamsConfig;
    /** on-disk schema version. */
    version?: number;
};
export type FilteringSettings = {
    /** TTL of synthesized blocked responses, in seconds. */
    blocked_ttl_secs: number;
    /** how blocked queries are answered. */
    blocking_mode: BlockingMode;
    /** a answer for blocked queries in `custom_ip` mode. */
    custom_block_ipv4: string;
    /** AAAA answer for blocked queries in `custom_ip` mode. */
    custom_block_ipv6: string;
    /** whether filtering applies at all. */
    enabled: boolean;
};
export type ServerUpdateResponse = {
    /** always `true`. */
    ok: boolean;
    /** whether the new binds need a restart to apply. */
    restart_required: boolean;
};
export type FiltersResponse = {
    /** how blocked queries are answered. */
    blocking_mode: BlockingMode;
    /** user-written rules, one per line. */
    custom_rules: string;
    /** whether filtering applies at all. */
    enabled: boolean;
    /** filter lists. */
    lists: FilterListConfig[];
};
export type CheckRequest = {
    /** domain to test. */
    domain: string;
    /** record type to test; defaults to `A`. */
    qtype?: string | null;
};
export type CheckResponse = {
    /** one of `allow`, `block`, or `rewrite`. */
    action: string;
    /** the filter list responsible, present whenever a rule matched
    (`Custom rules` for user-written rules). */
    list_name?: string | null;
    /** the matching rule text, if any. */
    rule?: string | null;
};
export type CustomRules = {
    /** rules, one per line. */
    rules: string;
};
export type NewList = {
    /** optional inline content (when no URL is given). */
    content?: string | null;
    /** whether the list's rules are applied. */
    enabled?: boolean;
    /** display name. */
    name: string;
    /** URL to fetch the list from. */
    url?: string | null;
};
export type AddListResponse = {
    /** the id assigned to the new list. */
    id: number;
    /** always `true`. */
    ok: boolean;
};
export type ListUpdate = {
    /** whether the list's rules are applied. */
    enabled?: boolean | null;
    /** new display name. */
    name?: string | null;
    /** new URL, fetched on the next refresh. */
    url?: string | null;
};
export type AddRule = {
    /** a single rule line to append to the custom rules, e.g. `@@||example.com^`
    or `||ads.example.com^`. used by the query-log "allow/block" actions. */
    rule: string;
};
export type AddRuleResponse = {
    /** `false` when the rule already existed (the append was a no-op). */
    added: boolean;
    /** always `true`. */
    ok: boolean;
    /** the (trimmed) rule that was processed. */
    rule: string;
};
export type Credentials = {
    /** plaintext password. */
    password: string;
    /** admin username. */
    username: string;
};
export type ActionDto = "forwarded" | "cached" | "blocked" | "rewritten" | "error";
export type LogEntryView = {
    /** outcome. */
    action: ActionDto;
    /** true if an `@@` exception allowed an otherwise-blocked query. */
    allowlisted: boolean;
    /** short summary of answer records (e.g. `["A 1.2.3.4"]`). */
    answers: string[];
    /** source address, or empty when anonymized. */
    client_ip: string;
    /** current display name of the client, if configured. */
    client_name?: string | null;
    /** whole-query processing time in milliseconds. */
    elapsed_ms: number;
    /** entry id. */
    id: number;
    /** filter list id responsible (blocked/rewritten queries only). */
    list_id?: number | null;
    /** matching filter-list name. */
    list_name?: string | null;
    /** record type label. */
    qtype: string;
    /** queried name in lowercase. */
    question: string;
    /** response code label. */
    rcode: string;
    /** matching rule text (blocked/rewritten queries only). */
    rule?: string | null;
    /** Unix epoch milliseconds. */
    time_ms: number;
    /** upstream that answered (forwarded queries only). */
    upstream?: string | null;
};
export type QueryLogResponse = {
    /** matching entries, newest first. */
    entries: LogEntryView[];
    /** `after` for continuing with newer entries. absent if there are no entries in the range, matching
    or not. */
    newest?: number | null;
    /** `before` for continuing with older entries, if there may be more. set even if the page is not
    full when looking for matches takes long. */
    next?: number | null;
};
export type SeriesPointDto = {
    /** blocked queries in this hour. */
    blocked: number;
    /** queries served from cache in this hour. */
    cached: number;
    /** Unix epoch hour (seconds / 3600). */
    hour: number;
    /** queries in this hour. */
    total: number;
};
export type TopEntryDto = {
    /** number of queries. */
    count: number;
    /** domain, client, or upstream name. */
    name: string;
};
export type LatencyPercentilesDto = {
    /** median. */
    p50: number;
    /** 90th percentile. */
    p90: number;
    /** 99th percentile. */
    p99: number;
};
export type StatsResponse = {
    /** blocked share of all queries, from 0 to 1. */
    block_rate: number;
    /** queries blocked by a rule. */
    blocked: number;
    /** lifetime fresh and stale cache hits. */
    cache_hits: number;
    /** cache lookups that found nothing servable and went upstream. */
    cache_misses: number;
    /** background refreshes that failed to resolve upstream. */
    cache_refresh_failures: number;
    /** background refreshes dispatched upstream. */
    cache_refreshes: number;
    /** current number of cached entries. */
    cache_size: number;
    /** stale hits that triggered background refreshes. */
    cache_stale_hits: number;
    /** queries served from cache. */
    cached: number;
    /** queries answered with an error. */
    errors: number;
    /** 95th percentile processing time of successful queries, in milliseconds. */
    p95_processing_ms: number;
    /** queries rewritten by a rule. */
    rewritten: number;
    /** hourly counts, oldest first. */
    series: SeriesPointDto[];
    /** most-blocked query names. */
    top_blocked_domains: TopEntryDto[];
    /** clients with the most queries. */
    top_clients: TopEntryDto[];
    /** most-resolved (non-blocked) query names. */
    top_resolved_domains: TopEntryDto[];
    /** upstreams with the most forwarded queries. */
    top_upstreams: TopEntryDto[];
    /** all recorded queries. */
    total: number;
    /** mean response time by upstream, in milliseconds. */
    upstream_avg_rtt_ms: {
        [key: string]: number;
    };
    /** response-time percentiles by upstream. */
    upstream_latency_pct: {
        [key: string]: LatencyPercentilesDto;
    };
};
export type StatusResponse = {
    /** whether the current request carries a valid session. */
    authed: boolean;
    /** DNS listen addresses (host:port). */
    dns_bind: string[];
    /** whether the initial admin account still needs to be created. */
    setup_needed: boolean;
    /** server version. */
    version: string;
};
export type TransportKindDto = "udp" | "tcp" | "tls" | "https" | "quic";
export type UpstreamStatDto = {
    /** smoothed time to answer live queries in milliseconds; `null` until it answered one. */
    avg_rtt_ms?: number | null;
    /** protocol used to reach the upstream. */
    kind: TransportKindDto;
    /** latest failure, cleared on recovery. */
    last_error?: string | null;
    /** display name. */
    name: string;
    /** upstream spec as configured. */
    spec: string;
    /** live queries that failed. */
    total_failures: number;
    /** live queries sent, excluding probes. */
    total_queries: number;
    /** whether the upstream is considered healthy. */
    up: boolean;
};
export type TestUpstream = {
    /** upstream spec to test. */
    spec: string;
};
export type TestResult = {
    /** failure message, if it did not answer. */
    error?: string | null;
    /** whether the upstream answered. */
    ok: boolean;
    /** round-trip time in milliseconds, if it answered. */
    rtt_ms?: number | null;
};
/**
 * returns the configured clients.
 */
export function getClients(opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: ClientConfig[];
    } | {
        status: 401;
        data: ErrorResponse;
    }>("/api/clients", {
        ...opts
    });
}
/**
 * creates a client.
 */
export function postClient(clientInput: ClientInput, opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: ClientConfig;
    } | {
        status: 400;
        data: ErrorResponse;
    }>("/api/clients", oazapfts.json({
        ...opts,
        method: "POST",
        body: clientInput
    }));
}
/**
 * replaces a client's settings.
 */
export function putClient(id: string, clientInput: ClientInput, opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: OkResponse;
    } | {
        status: 400;
        data: ErrorResponse;
    } | {
        status: 404;
        data: ErrorResponse;
    }>(`/api/clients/${encodeURIComponent(id)}`, oazapfts.json({
        ...opts,
        method: "PUT",
        body: clientInput
    }));
}
/**
 * deletes a client.
 */
export function deleteClient(id: string, opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: OkResponse;
    } | {
        status: 404;
        data: ErrorResponse;
    }>(`/api/clients/${encodeURIComponent(id)}`, {
        ...opts,
        method: "DELETE"
    });
}
/**
 * returns the full configuration without secrets.
 */
export function getConfig(opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: Config;
    } | {
        status: 401;
        data: ErrorResponse;
    }>("/api/config", {
        ...opts
    });
}
/**
 * replaces the cache settings.
 */
export function putCache(cacheConfig: CacheConfig, opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: OkResponse;
    } | {
        status: 400;
        data: ErrorResponse;
    }>("/api/config/cache", oazapfts.json({
        ...opts,
        method: "PUT",
        body: cacheConfig
    }));
}
/**
 * replaces the general filtering settings.
 */
export function putFiltering(filteringSettings: FilteringSettings, opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: OkResponse;
    } | {
        status: 400;
        data: ErrorResponse;
    }>("/api/config/filtering", oazapfts.json({
        ...opts,
        method: "PUT",
        body: filteringSettings
    }));
}
/**
 * replaces the privacy settings.
 */
export function putPrivacy(privacyConfig: PrivacyConfig, opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: OkResponse;
    } | {
        status: 400;
        data: ErrorResponse;
    }>("/api/config/privacy", oazapfts.json({
        ...opts,
        method: "PUT",
        body: privacyConfig
    }));
}
/**
 * replaces the query-log settings.
 */
export function putQuerylog(queryLogConfig: QueryLogConfig, opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: OkResponse;
    } | {
        status: 400;
        data: ErrorResponse;
    }>("/api/config/querylog", oazapfts.json({
        ...opts,
        method: "PUT",
        body: queryLogConfig
    }));
}
/**
 * replaces the listener settings.
 */
export function putServer(serverConfig: ServerConfig, opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: ServerUpdateResponse;
    } | {
        status: 400;
        data: ErrorResponse;
    }>("/api/config/server", oazapfts.json({
        ...opts,
        method: "PUT",
        body: serverConfig
    }));
}
/**
 * replaces the statistics settings.
 */
export function putStatsCfg(statsConfig: StatsConfig, opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: OkResponse;
    } | {
        status: 400;
        data: ErrorResponse;
    }>("/api/config/stats", oazapfts.json({
        ...opts,
        method: "PUT",
        body: statsConfig
    }));
}
/**
 * replaces the upstream settings.
 */
export function putUpstreams(upstreamsConfig: UpstreamsConfig, opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: OkResponse;
    } | {
        status: 400;
        data: ErrorResponse;
    }>("/api/config/upstreams", oazapfts.json({
        ...opts,
        method: "PUT",
        body: upstreamsConfig
    }));
}
/**
 * returns the filtering overview.
 */
export function getFilters(opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: FiltersResponse;
    } | {
        status: 401;
        data: ErrorResponse;
    }>("/api/filters", {
        ...opts
    });
}
/**
 * tests a domain against the current filter as an unnamed client.
 */
export function checkDomain(checkRequest: CheckRequest, opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: CheckResponse;
    } | {
        status: 400;
        data: ErrorResponse;
    } | {
        status: 401;
        data: ErrorResponse;
    }>("/api/filters/check", oazapfts.json({
        ...opts,
        method: "POST",
        body: checkRequest
    }));
}
/**
 * replaces the custom rules.
 */
export function putCustomRules(customRules: CustomRules, opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: OkResponse;
    } | {
        status: 400;
        data: ErrorResponse;
    }>("/api/filters/custom", oazapfts.json({
        ...opts,
        method: "PUT",
        body: customRules
    }));
}
/**
 * creates a filter list, fetching its text if it has a URL.
 */
export function addList(newList: NewList, opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: AddListResponse;
    } | {
        status: 400;
        data: ErrorResponse;
    }>("/api/filters/lists", oazapfts.json({
        ...opts,
        method: "POST",
        body: newList
    }));
}
/**
 * updates a filter list's settings.
 */
export function updateList(id: number, listUpdate: ListUpdate, opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: OkResponse;
    } | {
        status: 404;
        data: ErrorResponse;
    }>(`/api/filters/lists/${encodeURIComponent(id)}`, oazapfts.json({
        ...opts,
        method: "PUT",
        body: listUpdate
    }));
}
/**
 * deletes a filter list and its stored text.
 */
export function deleteList(id: number, opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: OkResponse;
    } | {
        status: 404;
        data: ErrorResponse;
    }>(`/api/filters/lists/${encodeURIComponent(id)}`, {
        ...opts,
        method: "DELETE"
    });
}
/**
 * fetches a filter list's text again.
 */
export function refreshList(id: number, opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: OkResponse;
    } | {
        status: 400;
        data: ErrorResponse;
    } | {
        status: 404;
        data: ErrorResponse;
    }>(`/api/filters/lists/${encodeURIComponent(id)}/refresh`, {
        ...opts,
        method: "POST"
    });
}
/**
 * appends a custom rule unless it already exists.
 */
export function addCustomRule(addRule: AddRule, opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: AddRuleResponse;
    } | {
        status: 400;
        data: ErrorResponse;
    }>("/api/filters/rule", oazapfts.json({
        ...opts,
        method: "POST",
        body: addRule
    }));
}
/**
 * exchanges credentials for a session cookie.
 */
export function login(credentials: Credentials, opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: OkResponse;
    } | {
        status: 401;
        data: ErrorResponse;
    }>("/api/login", oazapfts.json({
        ...opts,
        method: "POST",
        body: credentials
    }));
}
/**
 * clears the session cookie.
 */
export function logout(opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: OkResponse;
    }>("/api/logout", {
        ...opts,
        method: "POST"
    });
}
/**
 * returns a page of query-log entries, newest first.
 */
export function getQuerylog({ search, client, blockedOnly, before, after, limit }: {
    search?: string;
    client?: string;
    blockedOnly?: boolean;
    before?: number;
    after?: number;
    limit?: number;
} = {}, opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: QueryLogResponse;
    } | {
        status: 401;
        data: ErrorResponse;
    }>(`/api/querylog${QS.query(QS.explode({
        search,
        client,
        blocked_only: blockedOnly,
        before,
        after,
        limit
    }))}`, {
        ...opts
    });
}
/**
 * deletes every query-log entry.
 */
export function clearQuerylog(opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: OkResponse;
    } | {
        status: 401;
        data: ErrorResponse;
    }>("/api/querylog", {
        ...opts,
        method: "DELETE"
    });
}
/**
 * creates the admin account and logs in.
 */
export function setup(credentials: Credentials, opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: OkResponse;
    } | {
        status: 400;
        data: ErrorResponse;
    }>("/api/setup", oazapfts.json({
        ...opts,
        method: "POST",
        body: credentials
    }));
}
/**
 * returns a statistics snapshot.
 */
export function getStats({ top }: {
    top?: number;
} = {}, opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: StatsResponse;
    } | {
        status: 401;
        data: ErrorResponse;
    }>(`/api/stats${QS.query(QS.explode({
        top
    }))}`, {
        ...opts
    });
}
/**
 * clears statistics and cache counters.
 */
export function resetStats(opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: OkResponse;
    } | {
        status: 401;
        data: ErrorResponse;
    }>("/api/stats/reset", {
        ...opts,
        method: "POST"
    });
}
/**
 * reports setup and session state.
 */
export function status(opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: StatusResponse;
    }>("/api/status", {
        ...opts
    });
}
/**
 * returns the health of every upstream.
 */
export function getUpstreams(opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: UpstreamStatDto[];
    } | {
        status: 401;
        data: ErrorResponse;
    }>("/api/upstreams", {
        ...opts
    });
}
/**
 * sends one query to an upstream without saving it.
 */
export function testUpstream(testUpstream: TestUpstream, opts?: Oazapfts.RequestOpts) {
    return oazapfts.fetchJson<{
        status: 200;
        data: TestResult;
    } | {
        status: 400;
        data: ErrorResponse;
    }>("/api/upstreams/test", oazapfts.json({
        ...opts,
        method: "POST",
        body: testUpstream
    }));
}
