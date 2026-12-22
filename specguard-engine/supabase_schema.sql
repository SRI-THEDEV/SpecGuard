-- SpecGuard Supabase PostgreSQL Schema
-- If SUPABASE_URL / SUPABASE_KEY are unset, SpecGuard automatically falls back
-- to local SQLite (`specguard_local.db`) with matching columns.

create table if not exists public.scans (
    id uuid primary key default gen_random_uuid(),
    target_base_url text not null,
    spec_source text default '',
    openapi_version text default '',
    read_only boolean not null default false,
    total_endpoints integer not null default 0,
    passed_count integer not null default 0,
    critical_count integer not null default 0,
    high_count integer not null default 0,
    skipped_count integer not null default 0,
    status text not null default 'completed',
    created_at timestamptz not null default now()
);

create table if not exists public.endpoints (
    id uuid primary key default gen_random_uuid(),
    scan_id uuid not null references public.scans(id) on delete cascade,
    method text not null,
    path text not null,
    requires_auth boolean not null default false,
    operation_id text default '',
    summary text default '',
    path_params jsonb not null default '[]'::jsonb,
    created_at timestamptz not null default now()
);

create table if not exists public.findings (
    id uuid primary key default gen_random_uuid(),
    scan_id uuid not null references public.scans(id) on delete cascade,
    endpoint_id uuid references public.endpoints(id) on delete set null,
    method text not null,
    path text not null,
    resolved_path text default '',
    requires_auth boolean not null default false,
    vuln_type text not null,
    severity text not null,
    title text not null,
    description text default '',
    context_a_status integer,
    context_b_status integer,
    context_c_status integer,
    context_a_body jsonb,
    context_b_body jsonb,
    context_c_body jsonb,
    leaked_keys jsonb not null default '[]'::jsonb,
    diff_summary jsonb not null default '{}'::jsonb,
    ai_source text,
    ai_explanation text,
    created_at timestamptz not null default now()
);

create index if not exists idx_endpoints_scan_id on public.endpoints(scan_id);
create index if not exists idx_findings_scan_id on public.findings(scan_id);
create index if not exists idx_findings_endpoint_id on public.findings(endpoint_id);
create index if not exists idx_findings_severity on public.findings(severity);

-- Security: Enable Row Level Security (RLS) on all tables in public schema.
-- No anon/authenticated policies are granted by default, so scan data is only
-- accessible by the trusted backend using your Supabase secret (sb_secret_...)
-- or legacy service_role key (which bypasses RLS).
alter table public.scans enable row level security;
alter table public.endpoints enable row level security;
alter table public.findings enable row level security;
