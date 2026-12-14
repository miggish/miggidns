-- Schema of the miggidns control plane database as production has it: pg_dump --schema-only
-- --no-owner --no-privileges (PostgreSQL 18.6), 2026-11-19.
-- The psql meta-commands \restrict / \unrestrict are left out. Every miggidns-e2e test database starts
-- from it, and it is the first migration of the control plane.
--
-- PostgreSQL database dump
--


-- Dumped from database version 18.6 (Debian 18.6-1.pgdg13+2)
-- Dumped by pg_dump version 18.6 (Debian 18.6-1.pgdg13+2)

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET transaction_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: account_users; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.account_users (
    user_id text NOT NULL,
    account_id text NOT NULL
);


--
-- Name: accounts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.accounts (
    id text NOT NULL,
    name text,
    created_at timestamp with time zone,
    updated_at timestamp with time zone,
    owner_id text NOT NULL
);


--
-- Name: changes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.changes (
    pool_id text CONSTRAINT changes_account_id_not_null NOT NULL,
    seq bigint NOT NULL,
    hash bytea NOT NULL,
    update bytea NOT NULL,
    created_at timestamp with time zone NOT NULL
);


--
-- Name: email_tokens; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.email_tokens (
    id text NOT NULL,
    user_id text NOT NULL,
    purpose text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL
);


--
-- Name: instance_settings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.instance_settings (
    id bigint NOT NULL,
    registration_open boolean DEFAULT false NOT NULL
);


--
-- Name: instance_settings_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.instance_settings_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: instance_settings_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.instance_settings_id_seq OWNED BY public.instance_settings.id;


--
-- Name: invites; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.invites (
    id text NOT NULL,
    token_hash text NOT NULL,
    email text DEFAULT ''::text NOT NULL,
    created_by_id text,
    created_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    used_at timestamp with time zone,
    used_by_id text
);


--
-- Name: node_stats_minutes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.node_stats_minutes (
    node_id text NOT NULL,
    minute bigint NOT NULL,
    refused bigint DEFAULT 0 NOT NULL,
    form_err bigint DEFAULT 0 NOT NULL,
    not_imp bigint DEFAULT 0 NOT NULL,
    other bigint DEFAULT 0 NOT NULL,
    dropped bigint DEFAULT 0 NOT NULL,
    updates_forwarded bigint DEFAULT 0 NOT NULL,
    updates_failed bigint DEFAULT 0 NOT NULL,
    answer_t00 bigint DEFAULT 0 NOT NULL,
    answer_t01 bigint DEFAULT 0 NOT NULL,
    answer_t02 bigint DEFAULT 0 NOT NULL,
    answer_t03 bigint DEFAULT 0 NOT NULL,
    answer_t04 bigint DEFAULT 0 NOT NULL,
    answer_t05 bigint DEFAULT 0 NOT NULL,
    answer_t06 bigint DEFAULT 0 NOT NULL,
    answer_t07 bigint DEFAULT 0 NOT NULL,
    answer_t08 bigint DEFAULT 0 NOT NULL,
    answer_t09 bigint DEFAULT 0 NOT NULL,
    answer_t10 bigint DEFAULT 0 NOT NULL,
    answer_t11 bigint DEFAULT 0 NOT NULL,
    answer_t12 bigint DEFAULT 0 NOT NULL,
    answer_t13 bigint DEFAULT 0 NOT NULL,
    answer_t14 bigint DEFAULT 0 NOT NULL,
    answer_t15 bigint DEFAULT 0 NOT NULL,
    answer_t16 bigint DEFAULT 0 NOT NULL,
    answer_t17 bigint DEFAULT 0 NOT NULL,
    answer_t18 bigint DEFAULT 0 NOT NULL,
    answer_t19 bigint DEFAULT 0 NOT NULL,
    answer_t20 bigint DEFAULT 0 NOT NULL,
    answer_t21 bigint DEFAULT 0 NOT NULL,
    answer_t22 bigint DEFAULT 0 NOT NULL,
    answer_t23 bigint DEFAULT 0 NOT NULL,
    update_forward_t00 bigint DEFAULT 0 NOT NULL,
    update_forward_t01 bigint DEFAULT 0 NOT NULL,
    update_forward_t02 bigint DEFAULT 0 NOT NULL,
    update_forward_t03 bigint DEFAULT 0 NOT NULL,
    update_forward_t04 bigint DEFAULT 0 NOT NULL,
    update_forward_t05 bigint DEFAULT 0 NOT NULL,
    update_forward_t06 bigint DEFAULT 0 NOT NULL,
    update_forward_t07 bigint DEFAULT 0 NOT NULL,
    update_forward_t08 bigint DEFAULT 0 NOT NULL,
    update_forward_t09 bigint DEFAULT 0 NOT NULL,
    update_forward_t10 bigint DEFAULT 0 NOT NULL,
    update_forward_t11 bigint DEFAULT 0 NOT NULL,
    update_forward_t12 bigint DEFAULT 0 NOT NULL,
    update_forward_t13 bigint DEFAULT 0 NOT NULL,
    update_forward_t14 bigint DEFAULT 0 NOT NULL,
    update_forward_t15 bigint DEFAULT 0 NOT NULL,
    update_forward_t16 bigint DEFAULT 0 NOT NULL,
    update_forward_t17 bigint DEFAULT 0 NOT NULL,
    update_forward_t18 bigint DEFAULT 0 NOT NULL,
    update_forward_t19 bigint DEFAULT 0 NOT NULL,
    update_forward_t20 bigint DEFAULT 0 NOT NULL,
    update_forward_t21 bigint DEFAULT 0 NOT NULL,
    update_forward_t22 bigint DEFAULT 0 NOT NULL,
    update_forward_t23 bigint DEFAULT 0 NOT NULL,
    control_plane_rtt_t00 bigint DEFAULT 0 NOT NULL,
    control_plane_rtt_t01 bigint DEFAULT 0 NOT NULL,
    control_plane_rtt_t02 bigint DEFAULT 0 NOT NULL,
    control_plane_rtt_t03 bigint DEFAULT 0 NOT NULL,
    control_plane_rtt_t04 bigint DEFAULT 0 NOT NULL,
    control_plane_rtt_t05 bigint DEFAULT 0 NOT NULL,
    control_plane_rtt_t06 bigint DEFAULT 0 NOT NULL,
    control_plane_rtt_t07 bigint DEFAULT 0 NOT NULL,
    control_plane_rtt_t08 bigint DEFAULT 0 NOT NULL,
    control_plane_rtt_t09 bigint DEFAULT 0 NOT NULL,
    control_plane_rtt_t10 bigint DEFAULT 0 NOT NULL,
    control_plane_rtt_t11 bigint DEFAULT 0 NOT NULL,
    control_plane_rtt_t12 bigint DEFAULT 0 NOT NULL,
    control_plane_rtt_t13 bigint DEFAULT 0 NOT NULL,
    control_plane_rtt_t14 bigint DEFAULT 0 NOT NULL,
    control_plane_rtt_t15 bigint DEFAULT 0 NOT NULL,
    control_plane_rtt_t16 bigint DEFAULT 0 NOT NULL,
    control_plane_rtt_t17 bigint DEFAULT 0 NOT NULL,
    control_plane_rtt_t18 bigint DEFAULT 0 NOT NULL,
    control_plane_rtt_t19 bigint DEFAULT 0 NOT NULL,
    control_plane_rtt_t20 bigint DEFAULT 0 NOT NULL,
    control_plane_rtt_t21 bigint DEFAULT 0 NOT NULL,
    control_plane_rtt_t22 bigint DEFAULT 0 NOT NULL,
    control_plane_rtt_t23 bigint DEFAULT 0 NOT NULL,
    tcp_rtt_t00 bigint DEFAULT 0 NOT NULL,
    tcp_rtt_t01 bigint DEFAULT 0 NOT NULL,
    tcp_rtt_t02 bigint DEFAULT 0 NOT NULL,
    tcp_rtt_t03 bigint DEFAULT 0 NOT NULL,
    tcp_rtt_t04 bigint DEFAULT 0 NOT NULL,
    tcp_rtt_t05 bigint DEFAULT 0 NOT NULL,
    tcp_rtt_t06 bigint DEFAULT 0 NOT NULL,
    tcp_rtt_t07 bigint DEFAULT 0 NOT NULL,
    tcp_rtt_t08 bigint DEFAULT 0 NOT NULL,
    tcp_rtt_t09 bigint DEFAULT 0 NOT NULL,
    tcp_rtt_t10 bigint DEFAULT 0 NOT NULL,
    tcp_rtt_t11 bigint DEFAULT 0 NOT NULL,
    tcp_rtt_t12 bigint DEFAULT 0 NOT NULL,
    tcp_rtt_t13 bigint DEFAULT 0 NOT NULL,
    tcp_rtt_t14 bigint DEFAULT 0 NOT NULL,
    tcp_rtt_t15 bigint DEFAULT 0 NOT NULL,
    tcp_rtt_t16 bigint DEFAULT 0 NOT NULL,
    tcp_rtt_t17 bigint DEFAULT 0 NOT NULL,
    tcp_rtt_t18 bigint DEFAULT 0 NOT NULL,
    tcp_rtt_t19 bigint DEFAULT 0 NOT NULL,
    tcp_rtt_t20 bigint DEFAULT 0 NOT NULL,
    tcp_rtt_t21 bigint DEFAULT 0 NOT NULL,
    tcp_rtt_t22 bigint DEFAULT 0 NOT NULL,
    tcp_rtt_t23 bigint DEFAULT 0 NOT NULL
);


--
-- Name: nodes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.nodes (
    id text NOT NULL,
    name text NOT NULL,
    last_seen timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone,
    connection_ip text,
    cert_serial text DEFAULT ''::text NOT NULL,
    prev_cert_serial text DEFAULT ''::text NOT NULL,
    synced_seq bigint DEFAULT 0 NOT NULL,
    pool_id text NOT NULL,
    location text DEFAULT ''::text NOT NULL,
    stats_minute bigint DEFAULT 0 NOT NULL
);


--
-- Name: pools; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.pools (
    id text NOT NULL,
    name text NOT NULL,
    owner_account_id text,
    log_seq bigint DEFAULT 0 NOT NULL,
    log_hash bytea,
    log_floor bigint DEFAULT 0 NOT NULL,
    log_floor_hash bytea,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone
);


--
-- Name: records; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.records (
    id text NOT NULL,
    zone_id text NOT NULL,
    name text NOT NULL,
    type integer NOT NULL,
    ttl bigint DEFAULT 3600 NOT NULL,
    data text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone
);


--
-- Name: sessions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.sessions (
    id text NOT NULL,
    user_id text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    last_used_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    ip text DEFAULT ''::text NOT NULL,
    user_agent text DEFAULT ''::text NOT NULL
);


--
-- Name: setup_keys; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.setup_keys (
    key uuid DEFAULT gen_random_uuid() NOT NULL,
    name text NOT NULL,
    account_id text,
    expires_at timestamp with time zone NOT NULL,
    "limit" bigint,
    usage bigint DEFAULT 0 NOT NULL,
    last_used timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone,
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    pool_id text DEFAULT ''::text NOT NULL
);


--
-- Name: tsig_key_zones; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.tsig_key_zones (
    tsig_key_id uuid NOT NULL,
    zone_id text NOT NULL
);


--
-- Name: tsig_keys; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.tsig_keys (
    id uuid NOT NULL,
    name text NOT NULL,
    key_name text NOT NULL,
    algorithm text NOT NULL,
    secret text NOT NULL,
    account_id text NOT NULL,
    expires_at timestamp with time zone,
    last_used timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone
);


--
-- Name: users; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.users (
    id text NOT NULL,
    email text,
    password text,
    created_at timestamp with time zone,
    updated_at timestamp with time zone,
    name text,
    instance_admin boolean DEFAULT false NOT NULL,
    email_verified_at timestamp with time zone
);


--
-- Name: zone_keys; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.zone_keys (
    id text NOT NULL,
    zone_id text NOT NULL,
    role text NOT NULL,
    state text NOT NULL,
    algorithm smallint NOT NULL,
    flags integer NOT NULL,
    tag integer NOT NULL,
    public_key bytea NOT NULL,
    private_key bytea NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone,
    state_since timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    propagated_at timestamp with time zone
);


--
-- Name: zone_pools; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.zone_pools (
    zone_id text NOT NULL,
    pool_id text NOT NULL,
    zone_name text NOT NULL,
    state text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone
);


--
-- Name: zone_stats_hours; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.zone_stats_hours (
    zone_id text NOT NULL,
    hour bigint NOT NULL,
    node_id text NOT NULL,
    queries bigint DEFAULT 0 NOT NULL,
    answered bigint DEFAULT 0 NOT NULL,
    no_data bigint DEFAULT 0 NOT NULL,
    nx_domain bigint DEFAULT 0 NOT NULL,
    referral bigint DEFAULT 0 NOT NULL,
    serv_fail bigint DEFAULT 0 NOT NULL,
    other bigint DEFAULT 0 NOT NULL,
    q_a bigint DEFAULT 0 NOT NULL,
    q_ns bigint DEFAULT 0 NOT NULL,
    q_cname bigint DEFAULT 0 NOT NULL,
    q_soa bigint DEFAULT 0 NOT NULL,
    q_ptr bigint DEFAULT 0 NOT NULL,
    q_mx bigint DEFAULT 0 NOT NULL,
    q_txt bigint DEFAULT 0 NOT NULL,
    q_aaaa bigint DEFAULT 0 NOT NULL,
    q_srv bigint DEFAULT 0 NOT NULL,
    q_ds bigint DEFAULT 0 NOT NULL,
    q_dnskey bigint DEFAULT 0 NOT NULL,
    q_svcb bigint DEFAULT 0 NOT NULL,
    q_https bigint DEFAULT 0 NOT NULL,
    q_caa bigint DEFAULT 0 NOT NULL,
    q_any bigint DEFAULT 0 NOT NULL,
    q_other bigint DEFAULT 0 NOT NULL,
    tcp bigint DEFAULT 0 NOT NULL,
    dnssec_ok bigint DEFAULT 0 NOT NULL,
    truncated bigint DEFAULT 0 NOT NULL,
    bytes_in bigint DEFAULT 0 NOT NULL,
    bytes_out bigint DEFAULT 0 NOT NULL,
    answer_t00 bigint DEFAULT 0 NOT NULL,
    answer_t01 bigint DEFAULT 0 NOT NULL,
    answer_t02 bigint DEFAULT 0 NOT NULL,
    answer_t03 bigint DEFAULT 0 NOT NULL,
    answer_t04 bigint DEFAULT 0 NOT NULL,
    answer_t05 bigint DEFAULT 0 NOT NULL,
    answer_t06 bigint DEFAULT 0 NOT NULL,
    answer_t07 bigint DEFAULT 0 NOT NULL,
    answer_t08 bigint DEFAULT 0 NOT NULL,
    answer_t09 bigint DEFAULT 0 NOT NULL,
    answer_t10 bigint DEFAULT 0 NOT NULL,
    answer_t11 bigint DEFAULT 0 NOT NULL,
    answer_t12 bigint DEFAULT 0 NOT NULL,
    answer_t13 bigint DEFAULT 0 NOT NULL,
    answer_t14 bigint DEFAULT 0 NOT NULL,
    answer_t15 bigint DEFAULT 0 NOT NULL,
    answer_t16 bigint DEFAULT 0 NOT NULL,
    answer_t17 bigint DEFAULT 0 NOT NULL,
    answer_t18 bigint DEFAULT 0 NOT NULL,
    answer_t19 bigint DEFAULT 0 NOT NULL,
    answer_t20 bigint DEFAULT 0 NOT NULL,
    answer_t21 bigint DEFAULT 0 NOT NULL,
    answer_t22 bigint DEFAULT 0 NOT NULL,
    answer_t23 bigint DEFAULT 0 NOT NULL
);


--
-- Name: zone_stats_minutes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.zone_stats_minutes (
    zone_id text NOT NULL,
    minute bigint NOT NULL,
    queries bigint DEFAULT 0 NOT NULL,
    answered bigint DEFAULT 0 NOT NULL,
    no_data bigint DEFAULT 0 NOT NULL,
    nx_domain bigint DEFAULT 0 NOT NULL,
    referral bigint DEFAULT 0 NOT NULL,
    serv_fail bigint DEFAULT 0 NOT NULL,
    other bigint DEFAULT 0 NOT NULL,
    q_a bigint DEFAULT 0 NOT NULL,
    q_ns bigint DEFAULT 0 NOT NULL,
    q_cname bigint DEFAULT 0 NOT NULL,
    q_soa bigint DEFAULT 0 NOT NULL,
    q_ptr bigint DEFAULT 0 NOT NULL,
    q_mx bigint DEFAULT 0 NOT NULL,
    q_txt bigint DEFAULT 0 NOT NULL,
    q_aaaa bigint DEFAULT 0 NOT NULL,
    q_srv bigint DEFAULT 0 NOT NULL,
    q_ds bigint DEFAULT 0 NOT NULL,
    q_dnskey bigint DEFAULT 0 NOT NULL,
    q_svcb bigint DEFAULT 0 NOT NULL,
    q_https bigint DEFAULT 0 NOT NULL,
    q_caa bigint DEFAULT 0 NOT NULL,
    q_any bigint DEFAULT 0 NOT NULL,
    q_other bigint DEFAULT 0 NOT NULL,
    tcp bigint DEFAULT 0 NOT NULL,
    dnssec_ok bigint DEFAULT 0 NOT NULL,
    truncated bigint DEFAULT 0 NOT NULL,
    bytes_in bigint DEFAULT 0 NOT NULL,
    bytes_out bigint DEFAULT 0 NOT NULL,
    answer_t00 bigint DEFAULT 0 NOT NULL,
    answer_t01 bigint DEFAULT 0 NOT NULL,
    answer_t02 bigint DEFAULT 0 NOT NULL,
    answer_t03 bigint DEFAULT 0 NOT NULL,
    answer_t04 bigint DEFAULT 0 NOT NULL,
    answer_t05 bigint DEFAULT 0 NOT NULL,
    answer_t06 bigint DEFAULT 0 NOT NULL,
    answer_t07 bigint DEFAULT 0 NOT NULL,
    answer_t08 bigint DEFAULT 0 NOT NULL,
    answer_t09 bigint DEFAULT 0 NOT NULL,
    answer_t10 bigint DEFAULT 0 NOT NULL,
    answer_t11 bigint DEFAULT 0 NOT NULL,
    answer_t12 bigint DEFAULT 0 NOT NULL,
    answer_t13 bigint DEFAULT 0 NOT NULL,
    answer_t14 bigint DEFAULT 0 NOT NULL,
    answer_t15 bigint DEFAULT 0 NOT NULL,
    answer_t16 bigint DEFAULT 0 NOT NULL,
    answer_t17 bigint DEFAULT 0 NOT NULL,
    answer_t18 bigint DEFAULT 0 NOT NULL,
    answer_t19 bigint DEFAULT 0 NOT NULL,
    answer_t20 bigint DEFAULT 0 NOT NULL,
    answer_t21 bigint DEFAULT 0 NOT NULL,
    answer_t22 bigint DEFAULT 0 NOT NULL,
    answer_t23 bigint DEFAULT 0 NOT NULL
);


--
-- Name: zones; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.zones (
    id text NOT NULL,
    name text NOT NULL,
    account_id text NOT NULL,
    serial bigint NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone,
    dnssec_algorithm smallint DEFAULT 0 NOT NULL,
    keys_version bigint DEFAULT 0 NOT NULL,
    dnssec_removing_since timestamp with time zone,
    ds_state text DEFAULT ''::text NOT NULL,
    ds_checked_at timestamp with time zone,
    ds_error text DEFAULT ''::text NOT NULL,
    ds_ttl bigint DEFAULT 0 NOT NULL,
    ds_absent_since timestamp with time zone
);


--
-- Name: instance_settings id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.instance_settings ALTER COLUMN id SET DEFAULT nextval('public.instance_settings_id_seq'::regclass);


--
-- Name: account_users account_users_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.account_users
    ADD CONSTRAINT account_users_pkey PRIMARY KEY (user_id, account_id);


--
-- Name: accounts accounts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.accounts
    ADD CONSTRAINT accounts_pkey PRIMARY KEY (id);


--
-- Name: changes changes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.changes
    ADD CONSTRAINT changes_pkey PRIMARY KEY (pool_id, seq);


--
-- Name: email_tokens email_tokens_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.email_tokens
    ADD CONSTRAINT email_tokens_pkey PRIMARY KEY (id);


--
-- Name: instance_settings instance_settings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.instance_settings
    ADD CONSTRAINT instance_settings_pkey PRIMARY KEY (id);


--
-- Name: invites invites_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.invites
    ADD CONSTRAINT invites_pkey PRIMARY KEY (id);


--
-- Name: node_stats_minutes node_stats_minutes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.node_stats_minutes
    ADD CONSTRAINT node_stats_minutes_pkey PRIMARY KEY (node_id, minute);


--
-- Name: nodes nodes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.nodes
    ADD CONSTRAINT nodes_pkey PRIMARY KEY (id);


--
-- Name: pools pools_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.pools
    ADD CONSTRAINT pools_pkey PRIMARY KEY (id);


--
-- Name: records records_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.records
    ADD CONSTRAINT records_pkey PRIMARY KEY (id);


--
-- Name: sessions sessions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.sessions
    ADD CONSTRAINT sessions_pkey PRIMARY KEY (id);


--
-- Name: setup_keys setup_keys_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.setup_keys
    ADD CONSTRAINT setup_keys_pkey PRIMARY KEY (key);


--
-- Name: tsig_key_zones tsig_key_zones_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tsig_key_zones
    ADD CONSTRAINT tsig_key_zones_pkey PRIMARY KEY (tsig_key_id, zone_id);


--
-- Name: tsig_keys tsig_keys_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tsig_keys
    ADD CONSTRAINT tsig_keys_pkey PRIMARY KEY (id);


--
-- Name: users users_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_pkey PRIMARY KEY (id);


--
-- Name: zone_keys zone_keys_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.zone_keys
    ADD CONSTRAINT zone_keys_pkey PRIMARY KEY (id);


--
-- Name: zone_pools zone_pools_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.zone_pools
    ADD CONSTRAINT zone_pools_pkey PRIMARY KEY (zone_id, pool_id);


--
-- Name: zone_stats_hours zone_stats_hours_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.zone_stats_hours
    ADD CONSTRAINT zone_stats_hours_pkey PRIMARY KEY (zone_id, hour, node_id);


--
-- Name: zone_stats_minutes zone_stats_minutes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.zone_stats_minutes
    ADD CONSTRAINT zone_stats_minutes_pkey PRIMARY KEY (zone_id, minute);


--
-- Name: zones zones_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.zones
    ADD CONSTRAINT zones_pkey PRIMARY KEY (id);


--
-- Name: idx_changes_created_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_changes_created_at ON public.changes USING btree (created_at);


--
-- Name: idx_email_tokens_expires_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_email_tokens_expires_at ON public.email_tokens USING btree (expires_at);


--
-- Name: idx_email_tokens_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_email_tokens_user_id ON public.email_tokens USING btree (user_id);


--
-- Name: idx_invites_expires_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_invites_expires_at ON public.invites USING btree (expires_at);


--
-- Name: idx_invites_token_hash; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_invites_token_hash ON public.invites USING btree (token_hash);


--
-- Name: idx_node_stats_minutes_minute; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_node_stats_minutes_minute ON public.node_stats_minutes USING btree (minute);


--
-- Name: idx_nodes_pool_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_nodes_pool_id ON public.nodes USING btree (pool_id);


--
-- Name: idx_pools_owner_account_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_pools_owner_account_id ON public.pools USING btree (owner_account_id);


--
-- Name: idx_sessions_expires_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_sessions_expires_at ON public.sessions USING btree (expires_at);


--
-- Name: idx_sessions_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_sessions_user_id ON public.sessions USING btree (user_id);


--
-- Name: idx_setup_keys_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_setup_keys_id ON public.setup_keys USING btree (id);


--
-- Name: idx_tsig_keys_account_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_tsig_keys_account_id ON public.tsig_keys USING btree (account_id);


--
-- Name: idx_tsig_keys_key_name; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_tsig_keys_key_name ON public.tsig_keys USING btree (key_name);


--
-- Name: idx_zone_keys_zone_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_zone_keys_zone_id ON public.zone_keys USING btree (zone_id);


--
-- Name: idx_zone_pools_active; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_zone_pools_active ON public.zone_pools USING btree (pool_id, zone_name) WHERE (state = 'active'::text);


--
-- Name: idx_zone_pools_pool_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_zone_pools_pool_id ON public.zone_pools USING btree (pool_id);


--
-- Name: idx_zone_stats_hours_hour; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_zone_stats_hours_hour ON public.zone_stats_hours USING btree (hour);


--
-- Name: idx_zone_stats_minutes_minute; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_zone_stats_minutes_minute ON public.zone_stats_minutes USING btree (minute);


--
-- Name: zoneAccount; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX "zoneAccount" ON public.zones USING btree (name, account_id);


--
-- Name: account_users fk_account_users_account; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.account_users
    ADD CONSTRAINT fk_account_users_account FOREIGN KEY (account_id) REFERENCES public.accounts(id);


--
-- Name: account_users fk_account_users_user; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.account_users
    ADD CONSTRAINT fk_account_users_user FOREIGN KEY (user_id) REFERENCES public.users(id);


--
-- Name: accounts fk_accounts_owner; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.accounts
    ADD CONSTRAINT fk_accounts_owner FOREIGN KEY (owner_id) REFERENCES public.users(id);


--
-- Name: setup_keys fk_accounts_setup_keys; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.setup_keys
    ADD CONSTRAINT fk_accounts_setup_keys FOREIGN KEY (account_id) REFERENCES public.accounts(id);


--
-- Name: email_tokens fk_email_tokens_user; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.email_tokens
    ADD CONSTRAINT fk_email_tokens_user FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
-- Name: invites fk_invites_created_by; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.invites
    ADD CONSTRAINT fk_invites_created_by FOREIGN KEY (created_by_id) REFERENCES public.users(id) ON DELETE SET NULL;


--
-- Name: invites fk_invites_used_by; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.invites
    ADD CONSTRAINT fk_invites_used_by FOREIGN KEY (used_by_id) REFERENCES public.users(id) ON DELETE SET NULL;


--
-- Name: nodes fk_pools_nodes; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.nodes
    ADD CONSTRAINT fk_pools_nodes FOREIGN KEY (pool_id) REFERENCES public.pools(id);


--
-- Name: pools fk_pools_owner_account; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.pools
    ADD CONSTRAINT fk_pools_owner_account FOREIGN KEY (owner_account_id) REFERENCES public.accounts(id);


--
-- Name: sessions fk_sessions_user; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.sessions
    ADD CONSTRAINT fk_sessions_user FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
-- Name: tsig_key_zones fk_tsig_key_zones_tsig_key; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tsig_key_zones
    ADD CONSTRAINT fk_tsig_key_zones_tsig_key FOREIGN KEY (tsig_key_id) REFERENCES public.tsig_keys(id);


--
-- Name: tsig_key_zones fk_tsig_key_zones_zone; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tsig_key_zones
    ADD CONSTRAINT fk_tsig_key_zones_zone FOREIGN KEY (zone_id) REFERENCES public.zones(id);


--
-- Name: tsig_keys fk_tsig_keys_account; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tsig_keys
    ADD CONSTRAINT fk_tsig_keys_account FOREIGN KEY (account_id) REFERENCES public.accounts(id);


--
-- Name: zone_pools fk_zone_pools_pool; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.zone_pools
    ADD CONSTRAINT fk_zone_pools_pool FOREIGN KEY (pool_id) REFERENCES public.pools(id);


--
-- Name: zone_pools fk_zone_pools_zone; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.zone_pools
    ADD CONSTRAINT fk_zone_pools_zone FOREIGN KEY (zone_id) REFERENCES public.zones(id);


--
-- Name: zones fk_zones_account; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.zones
    ADD CONSTRAINT fk_zones_account FOREIGN KEY (account_id) REFERENCES public.accounts(id);


--
-- PostgreSQL database dump complete
--


